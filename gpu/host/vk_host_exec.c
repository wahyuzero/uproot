/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * Phase 6 Tahap 3A — Core Vulkan 1.1 Host Executor inside uproot-gpud.
 *
 * Design principles:
 *   - 100% lazy dlopen("/system/lib64/libvulkan.so") on first Vulkan RPC
 *     -> ZERO overhead for GLES/EGL-only apps.
 *   - Isolated in opcodes 0x4000..0x40FF with its own mutex (g_vk_mtx).
 *   - Per-device dynamic object tables + owner_pid tagging for leak-free
 *     dead-PID garbage collection (ugpu_host_vk_gc_pid).
 *   - 2-tier vkMapMemory: DEVICE_LOCAL=0 memfds; HOST_VISIBLE=persistent
 *     host mapping + shared memfd synced on flush/invalidate/submit/wait.
 *   - Swapchain: native OPTIMAL VkImage + pre-recorded vkCmdCopyImageToBuffer
 *     into cached staging buffer -> shared memfd -> guest X11/Wayland zero-copy.
 */
#define _GNU_SOURCE
#define VK_NO_PROTOTYPES
/* Build-time API header: Khronos Vulkan Headers <vulkan/vulkan_core.h> (Apache-2.0). */
#include <vulkan/vulkan_core.h>

#include "uproot_gpud.h"
#include "vk_bcn_emu.h"
#include "../common/vk_proto.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

/* Android NDK Vulkan AHB external memory structs (ABI-frozen Khronos defs; 0 NDK header deps) */
typedef struct {
    VkStructureType sType;
    const void     *pNext;
    void           *buffer; /* AHardwareBuffer* */
} uvk_import_ahb_info_t;

typedef struct {
    VkStructureType sType;
    void           *pNext;
    VkDeviceSize    allocationSize;
    uint32_t        memoryTypeBits;
} uvk_ahb_props_t;

typedef VkResult (VKAPI_PTR *PFN_uvkGetAHBProps)(VkDevice, const void *, uvk_ahb_props_t *);
#define UVK_STYPE_AHB_PROPS        ((VkStructureType)1000129001)
#define UVK_STYPE_IMPORT_AHB_INFO  ((VkStructureType)1000129003)
#define UVK_AHB_FMT_BLOB           33U
#define UVK_AHB_USAGE_VK_BLOB      ((1ULL << 1) | (1ULL << 5) | (1ULL << 24)) /* CPU_READ_OFTEN|CPU_WRITE_OFTEN|GPU_DATA_BUFFER */

#define UVK_MAX_DEVICES 64

/* -------- Dynamic handle table (1-based uint32_t IDs) -------- */
typedef struct {
    uint64_t *items;
    uint32_t  cap;
} uvk_tab_t;

static void tab_free(uvk_tab_t *t) {
    free(t->items);
    t->items = NULL;
    t->cap = 0;
}

static uint32_t tab_add(uvk_tab_t *t, uint64_t val) {
    if (val == 0) return 0;
    for (uint32_t i = 1; i < t->cap; i++) {
        if (t->items[i] == 0) {
            t->items[i] = val;
            return i;
        }
    }
    uint32_t old_cap = t->cap;
    uint32_t new_cap = old_cap ? old_cap * 2U : 64U;
    uint64_t *ni = (uint64_t *)realloc(t->items, (size_t)new_cap * sizeof(uint64_t));
    if (!ni) return 0;
    memset(ni + old_cap, 0, (size_t)(new_cap - old_cap) * sizeof(uint64_t));
    t->items = ni;
    t->cap = new_cap;
    uint32_t idx = old_cap ? old_cap : 1U;
    t->items[idx] = val;
    return idx;
}

static inline uint64_t tab_get(const uvk_tab_t *t, uint32_t id) {
    if (id == 0 || id >= t->cap) return 0;
    return t->items[id];
}

static inline uint64_t tab_take(uvk_tab_t *t, uint32_t id) {
    if (id == 0 || id >= t->cap) return 0;
    uint64_t v = t->items[id];
    t->items[id] = 0;
    return v;
}

/* -------- Host memory allocation record -------- */
typedef struct {
    VkDeviceMemory mem;
    void          *ahb;           /* Non-NULL when backed by zero-copy AHardwareBuffer BLOB */
    uint64_t       size;
    void          *host_ptr;      /* Persistent vkMapMemory on host (NULL if !HOST_VISIBLE) */
    int            shm_fd;        /* dmabuf_fd (zero_copy) or memfd shared with guest (-1 if !HOST_VISIBLE) */
    void          *shm_ptr;       /* mmap of memfd on host (NULL if zero_copy or !HOST_VISIBLE) */
    uint32_t       is_coherent;   /* Guest-visible memory type HOST_COHERENT flag */
    uint32_t       host_coherent; /* Actual host VkDeviceMemory HOST_COHERENT flag */
    uint32_t       zero_copy;     /* 1 = guest & GPU share same physical pages (0 memcpy!) */
    uint32_t       gpu_dirty;     /* 1 = GPU command wrote [dirty_lo, dirty_hi) on non-zero-copy mem */
    uint32_t       shader_bound;  /* 1 = bound to STORAGE_BUFFER/STORAGE_TEXEL/STORAGE_IMAGE or BDA */
    uint32_t       img_bound;     /* 1 = bound to at least one VkImage */
    uint64_t       dirty_lo;
    uint64_t       dirty_hi;
    uint64_t       dirty_seq;
} uvk_mem_rec_t;

/* -------- Host swapchain record -------- */
typedef struct {
    VkImage         image;
    VkDeviceMemory  image_mem;
    uint32_t        image_id;
    VkBuffer        staging_buf;
    VkDeviceMemory  staging_mem;
    void           *staging_ptr;
    uint32_t        staging_coherent;
    int             memfd;
    void           *memfd_map;
    int             ready_efd;    /* Persistent EFD_SEMAPHORE shared with guest WSI (0 per-frame SCM_RIGHTS!) */
    VkCommandBuffer copy_cb;
    VkFence         fence;
} uvk_swap_slot_t;

typedef struct {
    uint32_t                           width;
    uint32_t                           height;
    VkFormat                           format;
    uint32_t                           buf_size;
    uint32_t                           image_count;
    uvk_swap_slot_t                    slots[UGPU_VK_MAX_SWAP_IMAGES];

    /* Async pipelined present-copy worker (overlaps Mali GPU copy || memfd write || X11 blit!) */
    VkDevice                           vkdev;
    PFN_vkWaitForFences                fn_wait_fences;
    PFN_vkInvalidateMappedMemoryRanges fn_inv_mem;
    uint64_t                           present_count;
    int                                copy_sync_init;
    int                                copy_started;
    int                                copy_stop;
    pthread_t                          copy_thr;
    pthread_mutex_t                    copy_mtx;
    pthread_cond_t                     copy_cv;
    uint32_t                           q_idx[UGPU_VK_MAX_SWAP_IMAGES];
    uint32_t                           q_head;
    uint32_t                           q_tail;
    uint32_t                           q_count;
    int                                slot_inflight[UGPU_VK_MAX_SWAP_IMAGES];
} uvk_swapchain_rec_t;

/* -------- Device-level Vulkan function table -------- */
typedef struct {
    PFN_vkDestroyDevice                    vkDestroyDevice;
    PFN_vkGetDeviceQueue                   vkGetDeviceQueue;
    PFN_vkQueueSubmit                      vkQueueSubmit;
    PFN_vkQueueWaitIdle                    vkQueueWaitIdle;
    PFN_vkDeviceWaitIdle                   vkDeviceWaitIdle;

    PFN_vkAllocateMemory                   vkAllocateMemory;
    PFN_vkFreeMemory                       vkFreeMemory;
    PFN_vkMapMemory                        vkMapMemory;
    PFN_vkUnmapMemory                      vkUnmapMemory;
    PFN_vkFlushMappedMemoryRanges          vkFlushMappedMemoryRanges;
    PFN_vkInvalidateMappedMemoryRanges     vkInvalidateMappedMemoryRanges;

    PFN_vkBindBufferMemory                 vkBindBufferMemory;
    PFN_vkBindImageMemory                  vkBindImageMemory;
    PFN_vkGetBufferMemoryRequirements      vkGetBufferMemoryRequirements;
    PFN_vkGetImageMemoryRequirements       vkGetImageMemoryRequirements;
    PFN_vkGetBufferMemoryRequirements2     vkGetBufferMemoryRequirements2;
    PFN_vkGetImageMemoryRequirements2      vkGetImageMemoryRequirements2;
    PFN_vkBindBufferMemory2                vkBindBufferMemory2;
    PFN_vkBindImageMemory2                 vkBindImageMemory2;
    PFN_vkGetImageSubresourceLayout        vkGetImageSubresourceLayout;

    PFN_vkCreateFence                      vkCreateFence;
    PFN_vkDestroyFence                     vkDestroyFence;
    PFN_vkResetFences                      vkResetFences;
    PFN_vkGetFenceStatus                   vkGetFenceStatus;
    PFN_vkWaitForFences                    vkWaitForFences;

    PFN_vkCreateSemaphore                  vkCreateSemaphore;
    PFN_vkDestroySemaphore                 vkDestroySemaphore;

    PFN_vkCreateEvent                      vkCreateEvent;
    PFN_vkDestroyEvent                     vkDestroyEvent;
    PFN_vkGetEventStatus                   vkGetEventStatus;
    PFN_vkSetEvent                         vkSetEvent;
    PFN_vkResetEvent                       vkResetEvent;

    PFN_vkCreateQueryPool                  vkCreateQueryPool;
    PFN_vkDestroyQueryPool                 vkDestroyQueryPool;
    PFN_vkGetQueryPoolResults              vkGetQueryPoolResults;

    PFN_vkCreateBuffer                     vkCreateBuffer;
    PFN_vkDestroyBuffer                    vkDestroyBuffer;
    PFN_vkCreateBufferView                 vkCreateBufferView;
    PFN_vkDestroyBufferView                vkDestroyBufferView;

    PFN_vkCreateImage                      vkCreateImage;
    PFN_vkDestroyImage                     vkDestroyImage;
    PFN_vkCreateImageView                  vkCreateImageView;
    PFN_vkDestroyImageView                 vkDestroyImageView;

    PFN_vkCreateShaderModule               vkCreateShaderModule;
    PFN_vkDestroyShaderModule              vkDestroyShaderModule;
    PFN_vkCreatePipelineCache              vkCreatePipelineCache;
    PFN_vkDestroyPipelineCache             vkDestroyPipelineCache;
    PFN_vkGetPipelineCacheData             vkGetPipelineCacheData;
    PFN_vkMergePipelineCaches              vkMergePipelineCaches;
    PFN_vkCreateGraphicsPipelines          vkCreateGraphicsPipelines;
    PFN_vkCreateComputePipelines           vkCreateComputePipelines;
    PFN_vkDestroyPipeline                  vkDestroyPipeline;
    PFN_vkCreatePipelineLayout             vkCreatePipelineLayout;
    PFN_vkDestroyPipelineLayout            vkDestroyPipelineLayout;

    PFN_vkCreateSampler                    vkCreateSampler;
    PFN_vkDestroySampler                   vkDestroySampler;
    PFN_vkCreateDescriptorSetLayout        vkCreateDescriptorSetLayout;
    PFN_vkDestroyDescriptorSetLayout       vkDestroyDescriptorSetLayout;
    PFN_vkCreateDescriptorPool             vkCreateDescriptorPool;
    PFN_vkDestroyDescriptorPool            vkDestroyDescriptorPool;
    PFN_vkResetDescriptorPool              vkResetDescriptorPool;
    PFN_vkAllocateDescriptorSets           vkAllocateDescriptorSets;
    PFN_vkFreeDescriptorSets               vkFreeDescriptorSets;
    PFN_vkUpdateDescriptorSets             vkUpdateDescriptorSets;

    PFN_vkCreateFramebuffer                vkCreateFramebuffer;
    PFN_vkDestroyFramebuffer               vkDestroyFramebuffer;
    PFN_vkCreateRenderPass                 vkCreateRenderPass;
    PFN_vkDestroyRenderPass                vkDestroyRenderPass;
    PFN_vkGetRenderAreaGranularity         vkGetRenderAreaGranularity;

    PFN_vkCreateCommandPool                vkCreateCommandPool;
    PFN_vkDestroyCommandPool               vkDestroyCommandPool;
    PFN_vkResetCommandPool                 vkResetCommandPool;
    PFN_vkAllocateCommandBuffers           vkAllocateCommandBuffers;
    PFN_vkFreeCommandBuffers               vkFreeCommandBuffers;
    PFN_vkBeginCommandBuffer               vkBeginCommandBuffer;
    PFN_vkEndCommandBuffer                 vkEndCommandBuffer;
    PFN_vkResetCommandBuffer               vkResetCommandBuffer;

    PFN_vkCmdBindPipeline                  vkCmdBindPipeline;
    PFN_vkCmdSetViewport                   vkCmdSetViewport;
    PFN_vkCmdSetScissor                    vkCmdSetScissor;
    PFN_vkCmdSetLineWidth                  vkCmdSetLineWidth;
    PFN_vkCmdSetDepthBias                  vkCmdSetDepthBias;
    PFN_vkCmdSetBlendConstants             vkCmdSetBlendConstants;
    PFN_vkCmdSetDepthBounds                vkCmdSetDepthBounds;
    PFN_vkCmdSetStencilCompareMask         vkCmdSetStencilCompareMask;
    PFN_vkCmdSetStencilWriteMask           vkCmdSetStencilWriteMask;
    PFN_vkCmdSetStencilReference           vkCmdSetStencilReference;
    PFN_vkCmdBindDescriptorSets            vkCmdBindDescriptorSets;
    PFN_vkCmdBindIndexBuffer               vkCmdBindIndexBuffer;
    PFN_vkCmdBindVertexBuffers             vkCmdBindVertexBuffers;
    PFN_vkCmdDraw                          vkCmdDraw;
    PFN_vkCmdDrawIndexed                   vkCmdDrawIndexed;
    PFN_vkCmdDrawIndirect                  vkCmdDrawIndirect;
    PFN_vkCmdDrawIndexedIndirect           vkCmdDrawIndexedIndirect;
    PFN_vkCmdDispatch                      vkCmdDispatch;
    PFN_vkCmdDispatchIndirect              vkCmdDispatchIndirect;
    PFN_vkCmdCopyBuffer                    vkCmdCopyBuffer;
    PFN_vkCmdCopyImage                     vkCmdCopyImage;
    PFN_vkCmdBlitImage                     vkCmdBlitImage;
    PFN_vkCmdCopyBufferToImage             vkCmdCopyBufferToImage;
    PFN_vkCmdCopyImageToBuffer             vkCmdCopyImageToBuffer;
    PFN_vkCmdUpdateBuffer                  vkCmdUpdateBuffer;
    PFN_vkCmdFillBuffer                    vkCmdFillBuffer;
    PFN_vkCmdClearColorImage               vkCmdClearColorImage;
    PFN_vkCmdClearDepthStencilImage        vkCmdClearDepthStencilImage;
    PFN_vkCmdClearAttachments              vkCmdClearAttachments;
    PFN_vkCmdResolveImage                  vkCmdResolveImage;
    PFN_vkCmdSetEvent                      vkCmdSetEvent;
    PFN_vkCmdResetEvent                    vkCmdResetEvent;
    PFN_vkCmdWaitEvents                    vkCmdWaitEvents;
    PFN_vkCmdPipelineBarrier               vkCmdPipelineBarrier;
    PFN_vkCmdBeginQuery                    vkCmdBeginQuery;
    PFN_vkCmdEndQuery                      vkCmdEndQuery;
    PFN_vkCmdResetQueryPool                vkCmdResetQueryPool;
    PFN_vkCmdWriteTimestamp                vkCmdWriteTimestamp;
    PFN_vkCmdCopyQueryPoolResults          vkCmdCopyQueryPoolResults;
    PFN_vkCmdPushConstants                 vkCmdPushConstants;
    PFN_vkCmdBeginRenderPass               vkCmdBeginRenderPass;
    PFN_vkCmdNextSubpass                   vkCmdNextSubpass;
    PFN_vkCmdEndRenderPass                 vkCmdEndRenderPass;
    PFN_vkCmdExecuteCommands               vkCmdExecuteCommands;
    PFN_vkCmdSetDeviceMask                 vkCmdSetDeviceMask;
    PFN_vkCmdDispatchBase                  vkCmdDispatchBase;

    /* Tahap 3B — Zink / Vulkan 1.1+ extension device functions */
    PFN_vkGetSemaphoreCounterValue         vkGetSemaphoreCounterValue;
    PFN_vkWaitSemaphores                   vkWaitSemaphores;
    PFN_vkSignalSemaphore                  vkSignalSemaphore;
    PFN_vkCreateRenderPass2                vkCreateRenderPass2;
    PFN_vkCmdBeginRenderPass2              vkCmdBeginRenderPass2;
    PFN_vkCmdNextSubpass2                  vkCmdNextSubpass2;
    PFN_vkCmdEndRenderPass2                vkCmdEndRenderPass2;
    PFN_vkResetQueryPool                   vkResetQueryPool;
    PFN_vkCmdSetLineStippleEXT             vkCmdSetLineStipple;
    PFN_vkCmdBindTransformFeedbackBuffersEXT vkCmdBindTransformFeedbackBuffersEXT;
    PFN_vkCmdBeginTransformFeedbackEXT     vkCmdBeginTransformFeedbackEXT;
    PFN_vkCmdEndTransformFeedbackEXT       vkCmdEndTransformFeedbackEXT;
    PFN_vkCmdBeginQueryIndexedEXT          vkCmdBeginQueryIndexedEXT;
    PFN_vkCmdEndQueryIndexedEXT            vkCmdEndQueryIndexedEXT;
    PFN_vkCmdDrawIndirectByteCountEXT      vkCmdDrawIndirectByteCountEXT;
    PFN_uvkGetAHBProps                     vkGetAndroidHardwareBufferPropertiesANDROID;

    /* Tahap 3C — DXVK / Wine / Vulkan 1.2+1.3 host functions */
    PFN_vkGetBufferDeviceAddress           vkGetBufferDeviceAddress;
    PFN_vkCmdBeginRendering                vkCmdBeginRendering;
    PFN_vkCmdEndRendering                  vkCmdEndRendering;
    PFN_vkCmdDrawIndirectCount             vkCmdDrawIndirectCount;
    PFN_vkCmdDrawIndexedIndirectCount      vkCmdDrawIndexedIndirectCount;
} uvk_dev_fns_t;

/* Compact metadata for VK_KHR_dynamic_rendering emulation on Vulkan 1.1/1.2 hosts */
typedef struct {
    uint32_t              width;
    uint32_t              height;
    uint32_t              depth;
    VkSampleCountFlagBits samples;
    VkFormat              format;
    uint32_t              mem_id;
} uvk_img_meta_t;

typedef struct {
    uint32_t mem_id;
    uint64_t offset;
    uint64_t size;
} uvk_buf_bind_t;

typedef struct {
    uint32_t mem_id;
    uint64_t lo;
    uint64_t hi;
} uvk_cb_write_t;

typedef struct {
    uvk_cb_write_t *writes;
    uint32_t        write_cnt;
    uint32_t        write_cap;
    uint8_t         has_shader_write;
    uint8_t         has_img_write;
} uvk_cb_meta_t;

typedef struct {
    uint64_t last_sig_val;
    uint64_t last_sig_seq;
} uvk_sem_meta_t;

typedef struct {
    uint32_t img_id;
    VkFormat format;
    uint32_t base_mip;
    uint32_t layer_count;
} uvk_iv_meta_t;

typedef struct {
    uint32_t      color_cnt;
    uint32_t      view_mask;
    uint32_t      samples;
    VkFormat      color_fmts[8];
    uint8_t       color_load[8];
    uint8_t       color_store[8];
    uint8_t       color_has_res[8];
    VkImageLayout color_lay[8];
    VkImageLayout color_res_lay[8];
    VkFormat      ds_fmt;
    uint8_t       d_load, d_store, s_load, s_store;
    VkImageLayout ds_lay;
} uvk_dynr_rp_key_t;

typedef struct {
    uvk_dynr_rp_key_t key;
    VkRenderPass      rp;
} uvk_dynr_rp_entry_t;

typedef struct {
    VkRenderPass  rp;
    uint32_t      w, h, layers;
    uint32_t      att_cnt;
    VkImageView   ivs[17];
    VkFramebuffer fb;
} uvk_dynr_fb_entry_t;

typedef struct {
    int             used;
    uint32_t        id;
    int32_t         owner_pid;
    pthread_mutex_t mtx;
    VkDevice        dev;
    uvk_dev_fns_t   fn;
    VkCommandPool   internal_pool;
    uint32_t        internal_qf;
    int             has_native_dynr;

    uint32_t        num_queues;
    VkQueue         queues[UGPU_VK_MAX_QUEUES];
    uint32_t        queue_ids[UGPU_VK_MAX_QUEUES];

    uvk_bcn_ctx_t  *bcn;         /* Lazy BC1..BC7 GPU compute emulator (NULL until first BCn image) */

    uvk_img_meta_t *img_metas;
    uint32_t        img_meta_cap;
    uvk_iv_meta_t  *iv_metas;
    uint32_t        iv_meta_cap;
    uvk_buf_bind_t *buf_binds;
    uint32_t        buf_bind_cap;
    uint32_t       *bv_bufs;
    uint32_t        bv_buf_cap;
    uvk_cb_meta_t  *cb_metas;
    uint32_t        cb_meta_cap;
    uint64_t       *fence_seqs;
    uint32_t        fence_seq_cap;
    uvk_sem_meta_t *sem_metas;
    uint32_t        sem_meta_cap;
    uint64_t        submit_seq;

    uvk_dynr_rp_entry_t *dynr_rps;
    uint32_t             dynr_rp_cnt;
    uint32_t             dynr_rp_cap;
    uvk_dynr_fb_entry_t *dynr_fbs;
    uint32_t             dynr_fb_cnt;
    uint32_t             dynr_fb_cap;

    /* Lazy zero-filled dummy backing for VK_EXT_robustness2 nullDescriptor emulation */
    int             null_desc_init;
    VkBuffer        null_buf;
    VkDeviceMemory  null_buf_mem;
    VkBufferView    null_buf_view;
    VkImage         null_img;
    VkDeviceMemory  null_img_mem;
    VkImageView     null_img_view;
    VkSampler       null_sampler;

    uvk_tab_t       mems;        /* stores uvk_mem_rec_t* */
    uvk_tab_t       fences;
    uvk_tab_t       sems;
    uvk_tab_t       events;
    uvk_tab_t       buffers;
    uvk_tab_t       buf_views;
    uvk_tab_t       images;
    uvk_tab_t       img_views;
    uvk_tab_t       samplers;
    uvk_tab_t       shaders;
    uvk_tab_t       ds_layouts;
    uvk_tab_t       pipe_layouts;
    uvk_tab_t       pipe_caches;
    uvk_tab_t       render_passes;
    uvk_tab_t       framebuffers;
    uvk_tab_t       pipelines;
    uvk_tab_t       desc_pools;
    uvk_tab_t       desc_sets;
    uvk_tab_t       query_pools;
    uvk_tab_t       cmd_pools;
    uvk_tab_t       cmd_bufs;
    uvk_tab_t       cb_pool_ids; /* parallel to cmd_bufs: owning cmd_pool_id */
    uvk_tab_t       swapchains;  /* stores uvk_swapchain_rec_t* */
} uvk_host_dev_t;

/* -------- Global lazy Vulkan instance state -------- */
static pthread_mutex_t g_vk_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct {
    int                                    probed;
    int                                    available;
    void                                  *libvk;
    PFN_vkGetInstanceProcAddr              vkGetInstanceProcAddr;
    PFN_vkGetDeviceProcAddr                vkGetDeviceProcAddr;
    PFN_vkCreateInstance                   vkCreateInstance;
    PFN_vkDestroyInstance                  vkDestroyInstance;
    PFN_vkEnumerateInstanceVersion         vkEnumerateInstanceVersion;
    PFN_vkEnumeratePhysicalDevices         vkEnumeratePhysicalDevices;
    PFN_vkGetPhysicalDeviceProperties      vkGetPhysicalDeviceProperties;
    PFN_vkGetPhysicalDeviceFeatures        vkGetPhysicalDeviceFeatures;
    PFN_vkGetPhysicalDeviceMemoryProperties vkGetPhysicalDeviceMemoryProperties;
    PFN_vkGetPhysicalDeviceQueueFamilyProperties vkGetPhysicalDeviceQueueFamilyProperties;
    PFN_vkGetPhysicalDeviceFormatProperties vkGetPhysicalDeviceFormatProperties;
    PFN_vkGetPhysicalDeviceImageFormatProperties vkGetPhysicalDeviceImageFormatProperties;
    PFN_vkEnumerateDeviceExtensionProperties vkEnumerateDeviceExtensionProperties;
    PFN_vkGetPhysicalDeviceProperties2     vkGetPhysicalDeviceProperties2;
    PFN_vkGetPhysicalDeviceFeatures2       vkGetPhysicalDeviceFeatures2;
    PFN_vkCreateDevice                     vkCreateDevice;

    VkInstance                             inst;
    VkPhysicalDevice                       pd;
    uint32_t                               api_version;
    VkPhysicalDeviceProperties             props;
    VkPhysicalDeviceFeatures               features;
    VkPhysicalDeviceMemoryProperties       mem_props;
    VkPhysicalDeviceMemoryProperties       guest_mem_props;
    int                                    virt_dev_local;
    uint32_t                               virt_dev_host_mt;
    VkQueueFamilyProperties                qf_props[UGPU_VK_MAX_QUEUES];
    uint32_t                               num_qfs;
    uint64_t                               non_coherent_atom;

    VkExtensionProperties                 *host_exts;
    uint32_t                               num_host_exts;
    VkExtensionProperties                  adv_exts[UGPU_VK_MAX_ADV_EXTS];
    uint32_t                               num_adv_exts;
    int                                    has_driver_props;
    int                                    emu_bcn;
    int                                    has_native_dynr;
    int                                    has_native_demote;
    int                                    has_native_rob2;
    uint8_t                                shim_a2r10_vtx_mask; /* bits 0..2: A2R10G10B10_{SNORM,USCALED,SSCALED} */
    uint32_t                               raw_api_version;

    uint32_t                               next_dev_id;
    uvk_host_dev_t                        *devs[UVK_MAX_DEVICES];
} g_vk;

/* Safe whitelist of Vulkan 1.1+ & Zink device extensions forwarded when host supports them */
static const char *const k_safe_dev_exts[] = {
    "VK_KHR_get_memory_requirements2",
    "VK_KHR_bind_memory2",
    "VK_KHR_dedicated_allocation",
    "VK_KHR_maintenance1",
    "VK_KHR_maintenance2",
    "VK_KHR_maintenance3",
    "VK_KHR_driver_properties",
    "VK_KHR_storage_buffer_storage_class",
    "VK_KHR_variable_pointers",
    "VK_KHR_relaxed_block_layout",
    "VK_KHR_shader_float16_int8",
    "VK_KHR_16bit_storage",
    "VK_KHR_8bit_storage",
    "VK_KHR_shader_draw_parameters",
    "VK_KHR_multiview",
    "VK_KHR_device_group",
    /* Tahap 3B — Mesa Zink & Desktop GL 3.x-4.x hardware-backed extensions */
    "VK_KHR_timeline_semaphore",
    "VK_KHR_create_renderpass2",
    "VK_KHR_imageless_framebuffer",
    "VK_KHR_depth_stencil_resolve",
    "VK_KHR_separate_depth_stencil_layouts",
    "VK_KHR_image_format_list",
    "VK_KHR_shader_float_controls",
    "VK_KHR_spirv_1_4",
    "VK_KHR_uniform_buffer_standard_layout",
    "VK_KHR_vulkan_memory_model",
    "VK_KHR_sampler_mirror_clamp_to_edge",
    "VK_EXT_scalar_block_layout",
    "VK_EXT_index_type_uint8",
    "VK_EXT_4444_formats",
    "VK_EXT_image_robustness",
    "VK_EXT_separate_stencil_usage",
    "VK_EXT_shader_subgroup_ballot",
    "VK_EXT_shader_subgroup_vote",
    "VK_EXT_custom_border_color",
    "VK_EXT_provoking_vertex",
    "VK_EXT_line_rasterization",
    "VK_EXT_transform_feedback",
    "VK_EXT_host_query_reset",
    "VK_EXT_vertex_attribute_divisor",
    "VK_EXT_depth_clip_enable",
    /* Tahap 3C — DXVK / Wine / Vulkan 1.2+1.3 native passthrough extensions */
    "VK_KHR_buffer_device_address",
    "VK_KHR_shader_non_semantic_info",
    "VK_KHR_shader_subgroup_extended_types",
    "VK_EXT_subgroup_size_control",
    "VK_KHR_draw_indirect_count",
    "VK_EXT_astc_decode_mode",
    "VK_EXT_texture_compression_astc_hdr",
    "VK_KHR_synchronization2",
    "VK_KHR_copy_commands2",
    "VK_KHR_maintenance4",
    "VK_KHR_maintenance5",
    "VK_EXT_robustness2",
    "VK_KHR_format_feature_flags2",
    "VK_KHR_dynamic_rendering",
    "VK_EXT_shader_demote_to_helper_invocation",
    NULL
};

static void adv_ext_add_unique(const char *name, uint32_t spec_ver) {
    if (g_vk.num_adv_exts >= UGPU_VK_MAX_ADV_EXTS) return;
    for (uint32_t i = 0; i < g_vk.num_adv_exts; i++) {
        if (strcmp(g_vk.adv_exts[i].extensionName, name) == 0) return;
    }
    snprintf(g_vk.adv_exts[g_vk.num_adv_exts].extensionName, VK_MAX_EXTENSION_NAME_SIZE, "%s", name);
    g_vk.adv_exts[g_vk.num_adv_exts].specVersion = spec_ver;
    g_vk.num_adv_exts++;
}

static int host_supports_ext(const char *name) {
    for (uint32_t i = 0; i < g_vk.num_host_exts; i++) {
        if (strcmp(g_vk.host_exts[i].extensionName, name) == 0) return 1;
    }
    return 0;
}

static int vk_host_init_locked(void) {
    if (g_vk.probed) return g_vk.available ? 0 : -1;
    g_vk.probed = 1;
    g_vk.next_dev_id = 1;

    /* Runtime dlopen() of host Vulkan loader (Khronos Vulkan / Android NDK libvulkan.so,
     * Apache-2.0 ABI; loaded dynamically from host OS, not linked or bundled). */
    const char *paths[] = {
        "/system/lib64/libvulkan.so",
        "/system/lib/libvulkan.so",
        "libvulkan.so.1",
        "libvulkan.so",
        NULL
    };
    for (int i = 0; paths[i] && !g_vk.libvk; i++) {
        g_vk.libvk = dlopen(paths[i], RTLD_NOW | RTLD_LOCAL);
    }
    if (!g_vk.libvk) {
        if (g_api.verbose) fprintf(stderr, "[uproot-gpud/vk] dlopen libvulkan.so failed\n");
        return -1;
    }

    *(void **)(&g_vk.vkGetInstanceProcAddr) = dlsym(g_vk.libvk, "vkGetInstanceProcAddr");
    if (!g_vk.vkGetInstanceProcAddr) return -1;

    *(void **)(&g_vk.vkCreateInstance) = (void *)g_vk.vkGetInstanceProcAddr(VK_NULL_HANDLE, "vkCreateInstance");
    *(void **)(&g_vk.vkEnumerateInstanceVersion) = (void *)g_vk.vkGetInstanceProcAddr(VK_NULL_HANDLE, "vkEnumerateInstanceVersion");
    if (!g_vk.vkCreateInstance) return -1;

    uint32_t inst_ver = VK_API_VERSION_1_0;
    if (g_vk.vkEnumerateInstanceVersion) {
        (void)g_vk.vkEnumerateInstanceVersion(&inst_ver);
    }
    uint32_t req_ver = (inst_ver >= VK_API_VERSION_1_1) ? VK_API_VERSION_1_1 : VK_API_VERSION_1_0;

    VkApplicationInfo app = {0};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "uproot-gpud";
    app.applicationVersion = 1;
    app.pEngineName = "uproot-vk";
    app.engineVersion = 1;
    app.apiVersion = req_ver;

    VkInstanceCreateInfo ici = {0};
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;

    if (g_vk.vkCreateInstance(&ici, NULL, &g_vk.inst) != VK_SUCCESS || !g_vk.inst) {
        if (g_api.verbose) fprintf(stderr, "[uproot-gpud/vk] vkCreateInstance failed\n");
        return -1;
    }

#define LINST(fn) *(void **)(&g_vk.fn) = (void *)g_vk.vkGetInstanceProcAddr(g_vk.inst, #fn)
    LINST(vkDestroyInstance);
    LINST(vkGetDeviceProcAddr);
    LINST(vkEnumeratePhysicalDevices);
    LINST(vkGetPhysicalDeviceProperties);
    LINST(vkGetPhysicalDeviceFeatures);
    LINST(vkGetPhysicalDeviceMemoryProperties);
    LINST(vkGetPhysicalDeviceQueueFamilyProperties);
    LINST(vkGetPhysicalDeviceFormatProperties);
    LINST(vkGetPhysicalDeviceImageFormatProperties);
    LINST(vkEnumerateDeviceExtensionProperties);
    LINST(vkGetPhysicalDeviceProperties2);
    LINST(vkGetPhysicalDeviceFeatures2);
    if (!g_vk.vkGetPhysicalDeviceProperties2)
        *(void **)(&g_vk.vkGetPhysicalDeviceProperties2) = (void *)g_vk.vkGetInstanceProcAddr(g_vk.inst, "vkGetPhysicalDeviceProperties2KHR");
    if (!g_vk.vkGetPhysicalDeviceFeatures2)
        *(void **)(&g_vk.vkGetPhysicalDeviceFeatures2) = (void *)g_vk.vkGetInstanceProcAddr(g_vk.inst, "vkGetPhysicalDeviceFeatures2KHR");
    LINST(vkCreateDevice);
#undef LINST

    if (!g_vk.vkEnumeratePhysicalDevices || !g_vk.vkGetPhysicalDeviceProperties || !g_vk.vkCreateDevice) {
        return -1;
    }

    uint32_t npd = 0;
    if (g_vk.vkEnumeratePhysicalDevices(g_vk.inst, &npd, NULL) != VK_SUCCESS || npd == 0) {
        return -1;
    }
    VkPhysicalDevice pds[8];
    if (npd > 8) npd = 8;
    if (g_vk.vkEnumeratePhysicalDevices(g_vk.inst, &npd, pds) != VK_SUCCESS || npd == 0) {
        return -1;
    }
    g_vk.pd = pds[0];

    g_vk.vkGetPhysicalDeviceProperties(g_vk.pd, &g_vk.props);
    g_vk.vkGetPhysicalDeviceFeatures(g_vk.pd, &g_vk.features);
    g_vk.vkGetPhysicalDeviceMemoryProperties(g_vk.pd, &g_vk.mem_props);

    /* Expose up to Vulkan 1.3.x on native 1.2/1.3+ phones; keep 1.1.x on 1.1 phones unless
     * explicitly overridden via UPROOT_VK_API_VERSION=1.2 or 1.3 (Vortek-style opt-in). */
    uint32_t raw_ver = g_vk.props.apiVersion;
    g_vk.raw_api_version = raw_ver;
    if (VK_API_VERSION_MAJOR(raw_ver) > 1 || VK_API_VERSION_MINOR(raw_ver) > 3) {
        g_vk.props.apiVersion = VK_MAKE_API_VERSION(0, 1, 3, VK_API_VERSION_PATCH(raw_ver));
    }
    const char *ver_ov = getenv("UPROOT_VK_API_VERSION");
    if (ver_ov && ver_ov[0]) {
        if (strncmp(ver_ov, "1.3", 3) == 0 && g_vk.props.apiVersion < VK_API_VERSION_1_3) {
            g_vk.props.apiVersion = VK_MAKE_API_VERSION(0, 1, 3, 0);
        } else if (strncmp(ver_ov, "1.2", 3) == 0 && g_vk.props.apiVersion < VK_API_VERSION_1_2) {
            g_vk.props.apiVersion = VK_MAKE_API_VERSION(0, 1, 2, 0);
        }
    }
    g_vk.api_version = g_vk.props.apiVersion;
    const char *no_bcn = getenv("UPROOT_VK_NO_BCN");
    g_vk.emu_bcn = (!g_vk.features.textureCompressionBC && !(no_bcn && no_bcn[0] == '1')) ? 1 : 0;
    g_vk.non_coherent_atom = g_vk.props.limits.nonCoherentAtomSize;
    if (g_vk.non_coherent_atom == 0) g_vk.non_coherent_atom = 64;

    uint32_t nqf = 0;
    g_vk.vkGetPhysicalDeviceQueueFamilyProperties(g_vk.pd, &nqf, NULL);
    if (nqf > UGPU_VK_MAX_QUEUES) nqf = UGPU_VK_MAX_QUEUES;
    g_vk.vkGetPhysicalDeviceQueueFamilyProperties(g_vk.pd, &nqf, g_vk.qf_props);
    g_vk.num_qfs = nqf;

    /* Enumerate host device extensions & build safe guest advertisement list */
    uint32_t nhe = 0;
    if (g_vk.vkEnumerateDeviceExtensionProperties &&
        g_vk.vkEnumerateDeviceExtensionProperties(g_vk.pd, NULL, &nhe, NULL) == VK_SUCCESS && nhe > 0) {
        g_vk.host_exts = (VkExtensionProperties *)calloc(nhe, sizeof(VkExtensionProperties));
        if (g_vk.host_exts) {
            if (g_vk.vkEnumerateDeviceExtensionProperties(g_vk.pd, NULL, &nhe, g_vk.host_exts) == VK_SUCCESS) {
                g_vk.num_host_exts = nhe;
            }
        }
    }

    g_vk.num_adv_exts = 0;
    /* Always advertise guest/host-shimmed extensions (Try-Native-First when host has them) */
    adv_ext_add_unique("VK_KHR_swapchain", 70);
    adv_ext_add_unique("VK_KHR_descriptor_update_template", 1);
    if (host_supports_ext("VK_KHR_image_format_list")) {
        adv_ext_add_unique("VK_KHR_swapchain_mutable_format", 1);
    }

    g_vk.has_native_dynr = (g_vk.raw_api_version >= VK_API_VERSION_1_3 || host_supports_ext("VK_KHR_dynamic_rendering")) ? 1 : 0;
    g_vk.has_native_demote = (g_vk.raw_api_version >= VK_API_VERSION_1_3 || host_supports_ext("VK_EXT_shader_demote_to_helper_invocation")) ? 1 : 0;
    g_vk.has_native_rob2 = host_supports_ext("VK_EXT_robustness2") ? 1 : 0;

    for (int i = 0; k_safe_dev_exts[i] && g_vk.num_adv_exts < UGPU_VK_MAX_ADV_EXTS; i++) {
        for (uint32_t j = 0; j < g_vk.num_host_exts; j++) {
            if (strcmp(g_vk.host_exts[j].extensionName, k_safe_dev_exts[i]) == 0) {
                adv_ext_add_unique(g_vk.host_exts[j].extensionName, g_vk.host_exts[j].specVersion);
                if (strcmp(k_safe_dev_exts[i], "VK_KHR_driver_properties") == 0) {
                    g_vk.has_driver_props = 1;
                }
                break;
            }
        }
    }

    /* Tahap 3C shimmed Vulkan 1.2/1.3 DXVK/Wine extensions (available even on Vulkan 1.1 hosts) */
    adv_ext_add_unique("VK_KHR_synchronization2", 1);
    adv_ext_add_unique("VK_KHR_copy_commands2", 1);
    adv_ext_add_unique("VK_KHR_maintenance4", 2);
    adv_ext_add_unique("VK_KHR_maintenance5", 1);
    adv_ext_add_unique("VK_EXT_robustness2", 1);
    adv_ext_add_unique("VK_KHR_format_feature_flags2", 2);
    adv_ext_add_unique("VK_KHR_dynamic_rendering", 1);
    adv_ext_add_unique("VK_EXT_shader_demote_to_helper_invocation", 1);
    adv_ext_add_unique("VK_EXT_vertex_attribute_divisor", 3);
    adv_ext_add_unique("VK_EXT_depth_clip_enable", 1);

    /* Runtime-probe A2R10G10B10_{SNORM,USCALED,SSCALED} vertex buffer support:
     * If host supports the matching A2B10G10R10_* format as a vertex buffer but lacks
     * the BGRA-swizzled A2R10G10B10_* variant (common on mobile GPUs), advertise and
     * remap it at pipeline creation so GL_ARB_vertex_type_2_10_10_10_rev unlocks GL 3.3+. */
    g_vk.shim_a2r10_vtx_mask = 0;
    if (g_vk.vkGetPhysicalDeviceFormatProperties) {
        static const VkFormat k_a2r[3] = {
            VK_FORMAT_A2R10G10B10_SNORM_PACK32,
            VK_FORMAT_A2R10G10B10_USCALED_PACK32,
            VK_FORMAT_A2R10G10B10_SSCALED_PACK32,
        };
        static const VkFormat k_a2b[3] = {
            VK_FORMAT_A2B10G10R10_SNORM_PACK32,
            VK_FORMAT_A2B10G10R10_USCALED_PACK32,
            VK_FORMAT_A2B10G10R10_SSCALED_PACK32,
        };
        for (int fi = 0; fi < 3; fi++) {
            VkFormatProperties fr = {0}, fb = {0};
            g_vk.vkGetPhysicalDeviceFormatProperties(g_vk.pd, k_a2r[fi], &fr);
            g_vk.vkGetPhysicalDeviceFormatProperties(g_vk.pd, k_a2b[fi], &fb);
            if (!(fr.bufferFeatures & VK_FORMAT_FEATURE_VERTEX_BUFFER_BIT) &&
                 (fb.bufferFeatures & VK_FORMAT_FEATURE_VERTEX_BUFFER_BIT)) {
                g_vk.shim_a2r10_vtx_mask |= (uint8_t)(1U << fi);
            }
        }
    }

    /* When Vulkan HOST_VISIBLE slabs cannot use AHB zero-copy (--gpu=memfd or hosts
     * lacking VK_ANDROID_external_memory_android_hardware_buffer), UMA GPUs (Mali,
     * Adreno, PowerVR) often expose no pure DEVICE_LOCAL-only memory type (every
     * DEVICE_LOCAL type also sets HOST_VISIBLE_BIT). Mesa Zink then shares the same
     * persistently-mapped 2 MiB pb_slab between CPU staging buffers and GPU-rendered
     * VkImages/FBOs, so sync_g2h_locked() memcpy on vkQueueSubmit clobbers GPU FBOs
     * with stale zeros. Synthesizing a pure DEVICE_LOCAL-only virtual type at guest
     * index 0 (strict subset ordered before HOST_VISIBLE types per Vulkan §11.2)
     * isolates GPU-only images/buffers off memfd slabs, prevents G2H clobbering,
     * saves shadow-memfd RAM, and avoids pointless multi-MiB copies on submit. */
    g_vk.virt_dev_local = 0;
    g_vk.virt_dev_host_mt = 0;
    g_vk.guest_mem_props = g_vk.mem_props;
    int can_ahb_vk_zc = (!g_api.force_memfd && g_api.AHardwareBuffer_allocate &&
                         host_supports_ext("VK_ANDROID_external_memory_android_hardware_buffer") &&
                         host_supports_ext("VK_EXT_queue_family_foreign") &&
                         host_supports_ext("VK_KHR_sampler_ycbcr_conversion"));
    if (!can_ahb_vk_zc && g_vk.mem_props.memoryTypeCount > 0 &&
        g_vk.mem_props.memoryTypeCount < VK_MAX_MEMORY_TYPES) {
        int has_pure_dev_local = 0;
        uint32_t backing_mt = UINT32_MAX;
        for (uint32_t i = 0; i < g_vk.mem_props.memoryTypeCount; i++) {
            VkMemoryPropertyFlags pf = g_vk.mem_props.memoryTypes[i].propertyFlags;
            if (pf == VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) {
                has_pure_dev_local = 1;
                break;
            }
            if (backing_mt == UINT32_MAX &&
                (pf & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) &&
                !(pf & (VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT | VK_MEMORY_PROPERTY_PROTECTED_BIT))) {
                backing_mt = i;
            }
        }
        if (!has_pure_dev_local && backing_mt != UINT32_MAX) {
            g_vk.virt_dev_local = 1;
            g_vk.virt_dev_host_mt = backing_mt;
            g_vk.guest_mem_props.memoryTypeCount = g_vk.mem_props.memoryTypeCount + 1U;
            g_vk.guest_mem_props.memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
            g_vk.guest_mem_props.memoryTypes[0].heapIndex = g_vk.mem_props.memoryTypes[backing_mt].heapIndex;
            for (uint32_t i = 0; i < g_vk.mem_props.memoryTypeCount; i++) {
                g_vk.guest_mem_props.memoryTypes[i + 1U] = g_vk.mem_props.memoryTypes[i];
            }
        }
    }

    g_vk.available = 1;
    if (g_api.verbose) {
        fprintf(stderr, "[uproot-gpud/vk] Ready: %s | api=%u.%u.%u (raw=%u.%u.%u) | emuBCn=%d | qfs=%u | memTypes=%u (guest=%u virtDL=%d) | advExts=%u\n",
                g_vk.props.deviceName,
                VK_API_VERSION_MAJOR(g_vk.api_version),
                VK_API_VERSION_MINOR(g_vk.api_version),
                VK_API_VERSION_PATCH(g_vk.api_version),
                VK_API_VERSION_MAJOR(g_vk.raw_api_version),
                VK_API_VERSION_MINOR(g_vk.raw_api_version),
                VK_API_VERSION_PATCH(g_vk.raw_api_version),
                g_vk.emu_bcn,
                g_vk.num_qfs, g_vk.mem_props.memoryTypeCount,
                g_vk.guest_mem_props.memoryTypeCount, g_vk.virt_dev_local, g_vk.num_adv_exts);
    }
    return 0;
}

/* Probe whether host Vulkan meets Mesa Zink's minimum requirements (Vulkan 1.1+,
 * non-CPU hardware GPU, and VK_KHR_timeline_semaphore). Only invoked when the
 * caller passes --check-vk-zink so non-Zink distros keep libvulkan.so 100% lazy. */
int ugpu_host_vk_zink_ready(void) {
    pthread_mutex_lock(&g_vk_mtx);
    int ok = 0;
    if (vk_host_init_locked() == 0 && g_vk.available &&
        g_vk.api_version >= VK_API_VERSION_1_1 &&
        g_vk.props.deviceType != VK_PHYSICAL_DEVICE_TYPE_CPU &&
        host_supports_ext("VK_KHR_timeline_semaphore")) {
        ok = 1;
    }
    pthread_mutex_unlock(&g_vk_mtx);
    return ok;
}

static inline VkImageLayout vk_xlat_layout(VkImageLayout l) {
    if (l == VK_IMAGE_LAYOUT_PRESENT_SRC_KHR)
        return VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    return l;
}

static void load_dev_fns(VkDevice dev, uvk_dev_fns_t *fn) {
    memset(fn, 0, sizeof(*fn));
#define LD(name) do { \
    void *p = g_vk.vkGetDeviceProcAddr ? (void *)g_vk.vkGetDeviceProcAddr(dev, #name) : NULL; \
    if (!p && g_vk.vkGetInstanceProcAddr) p = (void *)g_vk.vkGetInstanceProcAddr(g_vk.inst, #name); \
    *(void **)(&fn->name) = p; \
} while (0)
    LD(vkDestroyDevice); LD(vkGetDeviceQueue); LD(vkQueueSubmit);
    LD(vkQueueWaitIdle); LD(vkDeviceWaitIdle);
    LD(vkAllocateMemory); LD(vkFreeMemory); LD(vkMapMemory); LD(vkUnmapMemory);
    LD(vkFlushMappedMemoryRanges); LD(vkInvalidateMappedMemoryRanges);
    LD(vkBindBufferMemory); LD(vkBindImageMemory);
    LD(vkGetBufferMemoryRequirements); LD(vkGetImageMemoryRequirements);
    LD(vkGetBufferMemoryRequirements2); LD(vkGetImageMemoryRequirements2);
    LD(vkBindBufferMemory2); LD(vkBindImageMemory2);
    LD(vkGetImageSubresourceLayout);
    LD(vkCreateFence); LD(vkDestroyFence); LD(vkResetFences);
    LD(vkGetFenceStatus); LD(vkWaitForFences);
    LD(vkCreateSemaphore); LD(vkDestroySemaphore);
    LD(vkCreateEvent); LD(vkDestroyEvent); LD(vkGetEventStatus);
    LD(vkSetEvent); LD(vkResetEvent);
    LD(vkCreateQueryPool); LD(vkDestroyQueryPool); LD(vkGetQueryPoolResults);
    LD(vkCreateBuffer); LD(vkDestroyBuffer);
    LD(vkCreateBufferView); LD(vkDestroyBufferView);
    LD(vkCreateImage); LD(vkDestroyImage);
    LD(vkCreateImageView); LD(vkDestroyImageView);
    LD(vkCreateShaderModule); LD(vkDestroyShaderModule);
    LD(vkCreatePipelineCache); LD(vkDestroyPipelineCache);
    LD(vkGetPipelineCacheData); LD(vkMergePipelineCaches);
    LD(vkCreateGraphicsPipelines); LD(vkCreateComputePipelines); LD(vkDestroyPipeline);
    LD(vkCreatePipelineLayout); LD(vkDestroyPipelineLayout);
    LD(vkCreateSampler); LD(vkDestroySampler);
    LD(vkCreateDescriptorSetLayout); LD(vkDestroyDescriptorSetLayout);
    LD(vkCreateDescriptorPool); LD(vkDestroyDescriptorPool); LD(vkResetDescriptorPool);
    LD(vkAllocateDescriptorSets); LD(vkFreeDescriptorSets); LD(vkUpdateDescriptorSets);
    LD(vkCreateFramebuffer); LD(vkDestroyFramebuffer);
    LD(vkCreateRenderPass); LD(vkDestroyRenderPass); LD(vkGetRenderAreaGranularity);
    LD(vkCreateCommandPool); LD(vkDestroyCommandPool); LD(vkResetCommandPool);
    LD(vkAllocateCommandBuffers); LD(vkFreeCommandBuffers);
    LD(vkBeginCommandBuffer); LD(vkEndCommandBuffer); LD(vkResetCommandBuffer);
    LD(vkCmdBindPipeline); LD(vkCmdSetViewport); LD(vkCmdSetScissor);
    LD(vkCmdSetLineWidth); LD(vkCmdSetDepthBias); LD(vkCmdSetBlendConstants);
    LD(vkCmdSetDepthBounds); LD(vkCmdSetStencilCompareMask); LD(vkCmdSetStencilWriteMask);
    LD(vkCmdSetStencilReference); LD(vkCmdBindDescriptorSets); LD(vkCmdBindIndexBuffer);
    LD(vkCmdBindVertexBuffers); LD(vkCmdDraw); LD(vkCmdDrawIndexed);
    LD(vkCmdDrawIndirect); LD(vkCmdDrawIndexedIndirect);
    LD(vkCmdDispatch); LD(vkCmdDispatchIndirect);
    LD(vkCmdCopyBuffer); LD(vkCmdCopyImage); LD(vkCmdBlitImage);
    LD(vkCmdCopyBufferToImage); LD(vkCmdCopyImageToBuffer);
    LD(vkCmdUpdateBuffer); LD(vkCmdFillBuffer);
    LD(vkCmdClearColorImage); LD(vkCmdClearDepthStencilImage);
    LD(vkCmdClearAttachments); LD(vkCmdResolveImage);
    LD(vkCmdSetEvent); LD(vkCmdResetEvent); LD(vkCmdWaitEvents);
    LD(vkCmdPipelineBarrier);
    LD(vkCmdBeginQuery); LD(vkCmdEndQuery); LD(vkCmdResetQueryPool);
    LD(vkCmdWriteTimestamp); LD(vkCmdCopyQueryPoolResults);
    LD(vkCmdPushConstants);
    LD(vkCmdBeginRenderPass); LD(vkCmdNextSubpass); LD(vkCmdEndRenderPass);
    LD(vkCmdExecuteCommands);
    LD(vkCmdSetDeviceMask); LD(vkCmdDispatchBase);
#define LD2(field, n1, n2) do { \
    void *p = g_vk.vkGetDeviceProcAddr ? (void *)g_vk.vkGetDeviceProcAddr(dev, n1) : NULL; \
    if (!p && g_vk.vkGetDeviceProcAddr) p = (void *)g_vk.vkGetDeviceProcAddr(dev, n2); \
    if (!p && g_vk.vkGetInstanceProcAddr) p = (void *)g_vk.vkGetInstanceProcAddr(g_vk.inst, n1); \
    if (!p && g_vk.vkGetInstanceProcAddr) p = (void *)g_vk.vkGetInstanceProcAddr(g_vk.inst, n2); \
    *(void **)(&fn->field) = p; \
} while (0)
    LD2(vkGetSemaphoreCounterValue, "vkGetSemaphoreCounterValueKHR", "vkGetSemaphoreCounterValue");
    LD2(vkWaitSemaphores,           "vkWaitSemaphoresKHR",           "vkWaitSemaphores");
    LD2(vkSignalSemaphore,          "vkSignalSemaphoreKHR",          "vkSignalSemaphore");
    LD2(vkCreateRenderPass2,        "vkCreateRenderPass2KHR",        "vkCreateRenderPass2");
    LD2(vkCmdBeginRenderPass2,      "vkCmdBeginRenderPass2KHR",      "vkCmdBeginRenderPass2");
    LD2(vkCmdNextSubpass2,          "vkCmdNextSubpass2KHR",          "vkCmdNextSubpass2");
    LD2(vkCmdEndRenderPass2,        "vkCmdEndRenderPass2KHR",        "vkCmdEndRenderPass2");
    LD2(vkResetQueryPool,           "vkResetQueryPoolEXT",           "vkResetQueryPool");
    LD2(vkCmdSetLineStipple,        "vkCmdSetLineStippleEXT",        "vkCmdSetLineStippleKHR");
    if (!fn->vkCmdSetLineStipple) LD2(vkCmdSetLineStipple, "vkCmdSetLineStipple", "vkCmdSetLineStippleEXT");
    LD(vkCmdBindTransformFeedbackBuffersEXT);
    LD(vkCmdBeginTransformFeedbackEXT);
    LD(vkCmdEndTransformFeedbackEXT);
    LD(vkCmdBeginQueryIndexedEXT);
    LD(vkCmdEndQueryIndexedEXT);
    LD(vkCmdDrawIndirectByteCountEXT);
    LD(vkGetAndroidHardwareBufferPropertiesANDROID);
    LD2(vkGetBufferDeviceAddress,      "vkGetBufferDeviceAddressKHR",      "vkGetBufferDeviceAddress");
    LD2(vkCmdBeginRendering,           "vkCmdBeginRenderingKHR",           "vkCmdBeginRendering");
    LD2(vkCmdEndRendering,             "vkCmdEndRenderingKHR",             "vkCmdEndRendering");
    LD2(vkCmdDrawIndirectCount,        "vkCmdDrawIndirectCountKHR",        "vkCmdDrawIndirectCount");
    LD2(vkCmdDrawIndexedIndirectCount, "vkCmdDrawIndexedIndirectCountKHR", "vkCmdDrawIndexedIndirectCount");
#undef LD2
#undef LD
}

static uvk_host_dev_t *find_dev_locked(uint32_t dev_id) {
    if (dev_id == 0) return NULL;
    for (int i = 0; i < UVK_MAX_DEVICES; i++) {
        if (g_vk.devs[i] && g_vk.devs[i]->id == dev_id) return g_vk.devs[i];
    }
    return NULL;
}

static VkQueue find_queue_locked(uvk_host_dev_t *d, uint32_t qid) {
    for (uint32_t i = 0; i < d->num_queues; i++) {
        if (d->queue_ids[i] == qid) return d->queues[i];
    }
    return VK_NULL_HANDLE;
}

static void vk_swap_copy_slot(uvk_swapchain_rec_t *sc, uint32_t idx) {
    uvk_swap_slot_t *sl = &sc->slots[idx];
    if (!sl->staging_ptr || !sl->memfd_map) return;
    if (!sl->staging_coherent && sc->fn_inv_mem) {
        VkMappedMemoryRange mmr = { VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, NULL, sl->staging_mem, 0, VK_WHOLE_SIZE };
        (void)sc->fn_inv_mem(sc->vkdev, 1, &mmr);
    }
    if (sc->format == VK_FORMAT_B8G8R8A8_UNORM || sc->format == VK_FORMAT_B8G8R8A8_SRGB) {
        memcpy(sl->memfd_map, sl->staging_ptr, sc->buf_size);
    } else {
        /* Swap R<->B for RGBA8 -> X11/Wayland BGRA8 (ARGB8888 LE) */
        const uint32_t *src = (const uint32_t *)sl->staging_ptr;
        uint32_t *dst = (uint32_t *)sl->memfd_map;
        uint32_t npx = sc->width * sc->height;
        for (uint32_t i = 0; i < npx; i++) {
            uint32_t p = src[i];
            dst[i] = (p & 0xFF00FF00U) | ((p & 0x000000FFU) << 16) | ((p & 0x00FF0000U) >> 16);
        }
    }
}

static void *vk_swap_copy_thread_main(void *arg) {
    uvk_swapchain_rec_t *sc = (uvk_swapchain_rec_t *)arg;
    for (;;) {
        pthread_mutex_lock(&sc->copy_mtx);
        while (sc->q_count == 0 && !sc->copy_stop) {
            pthread_cond_wait(&sc->copy_cv, &sc->copy_mtx);
        }
        if (sc->q_count == 0 && sc->copy_stop) {
            pthread_mutex_unlock(&sc->copy_mtx);
            break;
        }
        uint32_t idx = sc->q_idx[sc->q_head];
        sc->q_head = (sc->q_head + 1U) % UGPU_VK_MAX_SWAP_IMAGES;
        sc->q_count--;
        pthread_mutex_unlock(&sc->copy_mtx);

        if (sc->fn_wait_fences && sc->slots[idx].fence) {
            (void)sc->fn_wait_fences(sc->vkdev, 1, &sc->slots[idx].fence, VK_TRUE, 5000000000ULL);
        }
        vk_swap_copy_slot(sc, idx);
        if (sc->slots[idx].ready_efd >= 0) {
            uint64_t one = 1ULL;
            (void)write(sc->slots[idx].ready_efd, &one, sizeof(one));
        }

        pthread_mutex_lock(&sc->copy_mtx);
        sc->slot_inflight[idx] = 0;
        pthread_cond_broadcast(&sc->copy_cv);
        pthread_mutex_unlock(&sc->copy_mtx);
    }
    return NULL;
}

static void destroy_swapchain_rec_locked(uvk_host_dev_t *d, uvk_swapchain_rec_t *sc) {
    if (!sc) return;
    if (sc->copy_started) {
        pthread_mutex_lock(&sc->copy_mtx);
        sc->copy_stop = 1;
        pthread_cond_broadcast(&sc->copy_cv);
        pthread_mutex_unlock(&sc->copy_mtx);
        pthread_join(sc->copy_thr, NULL);
        sc->copy_started = 0;
    }
    if (sc->copy_sync_init) {
        pthread_cond_destroy(&sc->copy_cv);
        pthread_mutex_destroy(&sc->copy_mtx);
        sc->copy_sync_init = 0;
    }
    for (uint32_t i = 0; i < sc->image_count; i++) {
        uvk_swap_slot_t *sl = &sc->slots[i];
        if (sl->fence) d->fn.vkDestroyFence(d->dev, sl->fence, NULL);
        if (sl->copy_cb && d->internal_pool) {
            d->fn.vkFreeCommandBuffers(d->dev, d->internal_pool, 1, &sl->copy_cb);
        }
        if (sl->ready_efd >= 0) { close(sl->ready_efd); sl->ready_efd = -1; }
        if (sl->memfd_map && sl->memfd_map != MAP_FAILED && sc->buf_size > 0) {
            munmap(sl->memfd_map, sc->buf_size);
        }
        if (sl->memfd >= 0) { close(sl->memfd); sl->memfd = -1; }
        if (sl->staging_ptr && sl->staging_mem) {
            d->fn.vkUnmapMemory(d->dev, sl->staging_mem);
        }
        if (sl->staging_buf) d->fn.vkDestroyBuffer(d->dev, sl->staging_buf, NULL);
        if (sl->staging_mem) d->fn.vkFreeMemory(d->dev, sl->staging_mem, NULL);
        if (sl->image_id) (void)tab_take(&d->images, sl->image_id);
        if (sl->image) d->fn.vkDestroyImage(d->dev, sl->image, NULL);
        if (sl->image_mem) d->fn.vkFreeMemory(d->dev, sl->image_mem, NULL);
    }
    free(sc);
}

static void destroy_mem_rec_locked(uvk_host_dev_t *d, uvk_mem_rec_t *mr) {
    if (!mr) return;
    if (mr->shm_ptr && mr->shm_ptr != MAP_FAILED && mr->size > 0) {
        munmap(mr->shm_ptr, (size_t)mr->size);
    }
    if (mr->shm_fd >= 0) close(mr->shm_fd);
    if (mr->host_ptr && mr->mem) {
        d->fn.vkUnmapMemory(d->dev, mr->mem);
    }
    if (mr->mem) d->fn.vkFreeMemory(d->dev, mr->mem, NULL);
    if (mr->ahb && g_api.AHardwareBuffer_release) {
        g_api.AHardwareBuffer_release(mr->ahb);
    }
    free(mr);
}

static int vk_extract_ahb_fd(void *ahb, uint64_t *out_sz) {
    if (!ahb || !g_api.AHardwareBuffer_sendHandleToUnixSocket) return -1;
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) return -1;
    if (g_api.AHardwareBuffer_sendHandleToUnixSocket(ahb, sp[0]) != 0) {
        close(sp[0]); close(sp[1]);
        return -1;
    }
    char buf[16];
    struct iovec iov = { buf, sizeof(buf) };
    char cbuf[256];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t n = recvmsg(sp[1], &msg, MSG_CMSG_CLOEXEC);
    close(sp[0]);
    close(sp[1]);
    if (n < 0) return -1;

    int best_fd = -1;
    off_t best_sz = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            int nf = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            int *fds = (int *)CMSG_DATA(c);
            for (int i = 0; i < nf; i++) {
                off_t sz = lseek(fds[i], 0, SEEK_END);
                if (sz > best_sz) {
                    if (best_fd >= 0) close(best_fd);
                    best_fd = fds[i];
                    best_sz = sz;
                } else {
                    close(fds[i]);
                }
            }
        }
    }
    if (best_fd >= 0 && best_sz > 0 && out_sz) *out_sz = (uint64_t)best_sz;
    return best_fd;
}

static void destroy_dev_full(uvk_host_dev_t *d) {
    if (!d) return;
    pthread_mutex_lock(&d->mtx);
    if (d->dev) {
        if (d->fn.vkDeviceWaitIdle) d->fn.vkDeviceWaitIdle(d->dev);
        for (uint32_t i = 1; i < d->swapchains.cap; i++) {
            uvk_swapchain_rec_t *sc = (uvk_swapchain_rec_t *)(uintptr_t)d->swapchains.items[i];
            if (sc) destroy_swapchain_rec_locked(d, sc);
        }
        for (uint32_t i = 1; i < d->cmd_pools.cap; i++) {
            VkCommandPool cp = (VkCommandPool)d->cmd_pools.items[i];
            if (cp && d->fn.vkDestroyCommandPool) d->fn.vkDestroyCommandPool(d->dev, cp, NULL);
        }
        for (uint32_t i = 1; i < d->desc_pools.cap; i++) {
            VkDescriptorPool dp = (VkDescriptorPool)d->desc_pools.items[i];
            if (dp && d->fn.vkDestroyDescriptorPool) d->fn.vkDestroyDescriptorPool(d->dev, dp, NULL);
        }
        for (uint32_t i = 1; i < d->pipelines.cap; i++) {
            VkPipeline p = (VkPipeline)d->pipelines.items[i];
            if (p && d->fn.vkDestroyPipeline) d->fn.vkDestroyPipeline(d->dev, p, NULL);
        }
        for (uint32_t i = 1; i < d->framebuffers.cap; i++) {
            VkFramebuffer fb = (VkFramebuffer)d->framebuffers.items[i];
            if (fb && d->fn.vkDestroyFramebuffer) d->fn.vkDestroyFramebuffer(d->dev, fb, NULL);
        }
        for (uint32_t i = 1; i < d->render_passes.cap; i++) {
            VkRenderPass rp = (VkRenderPass)d->render_passes.items[i];
            if (rp && d->fn.vkDestroyRenderPass) d->fn.vkDestroyRenderPass(d->dev, rp, NULL);
        }
        for (uint32_t i = 1; i < d->pipe_caches.cap; i++) {
            VkPipelineCache pc = (VkPipelineCache)d->pipe_caches.items[i];
            if (pc && d->fn.vkDestroyPipelineCache) d->fn.vkDestroyPipelineCache(d->dev, pc, NULL);
        }
        for (uint32_t i = 1; i < d->pipe_layouts.cap; i++) {
            VkPipelineLayout pl = (VkPipelineLayout)d->pipe_layouts.items[i];
            if (pl && d->fn.vkDestroyPipelineLayout) d->fn.vkDestroyPipelineLayout(d->dev, pl, NULL);
        }
        for (uint32_t i = 1; i < d->ds_layouts.cap; i++) {
            VkDescriptorSetLayout dl = (VkDescriptorSetLayout)d->ds_layouts.items[i];
            if (dl && d->fn.vkDestroyDescriptorSetLayout) d->fn.vkDestroyDescriptorSetLayout(d->dev, dl, NULL);
        }
        for (uint32_t i = 1; i < d->shaders.cap; i++) {
            VkShaderModule sm = (VkShaderModule)d->shaders.items[i];
            if (sm && d->fn.vkDestroyShaderModule) d->fn.vkDestroyShaderModule(d->dev, sm, NULL);
        }
        for (uint32_t i = 1; i < d->samplers.cap; i++) {
            VkSampler s = (VkSampler)d->samplers.items[i];
            if (s && d->fn.vkDestroySampler) d->fn.vkDestroySampler(d->dev, s, NULL);
        }
        for (uint32_t i = 1; i < d->img_views.cap; i++) {
            VkImageView iv = (VkImageView)d->img_views.items[i];
            if (iv && d->fn.vkDestroyImageView) d->fn.vkDestroyImageView(d->dev, iv, NULL);
        }
        for (uint32_t i = 1; i < d->images.cap; i++) {
            VkImage im = (VkImage)d->images.items[i];
            if (im && d->fn.vkDestroyImage) d->fn.vkDestroyImage(d->dev, im, NULL);
        }
        for (uint32_t i = 1; i < d->buf_views.cap; i++) {
            VkBufferView bv = (VkBufferView)d->buf_views.items[i];
            if (bv && d->fn.vkDestroyBufferView) d->fn.vkDestroyBufferView(d->dev, bv, NULL);
        }
        for (uint32_t i = 1; i < d->buffers.cap; i++) {
            VkBuffer b = (VkBuffer)d->buffers.items[i];
            if (b && d->fn.vkDestroyBuffer) d->fn.vkDestroyBuffer(d->dev, b, NULL);
        }
        for (uint32_t i = 1; i < d->query_pools.cap; i++) {
            VkQueryPool qp = (VkQueryPool)d->query_pools.items[i];
            if (qp && d->fn.vkDestroyQueryPool) d->fn.vkDestroyQueryPool(d->dev, qp, NULL);
        }
        for (uint32_t i = 1; i < d->events.cap; i++) {
            VkEvent ev = (VkEvent)d->events.items[i];
            if (ev && d->fn.vkDestroyEvent) d->fn.vkDestroyEvent(d->dev, ev, NULL);
        }
        for (uint32_t i = 1; i < d->sems.cap; i++) {
            VkSemaphore sm = (VkSemaphore)d->sems.items[i];
            if (sm && d->fn.vkDestroySemaphore) d->fn.vkDestroySemaphore(d->dev, sm, NULL);
        }
        for (uint32_t i = 1; i < d->fences.cap; i++) {
            VkFence f = (VkFence)d->fences.items[i];
            if (f && d->fn.vkDestroyFence) d->fn.vkDestroyFence(d->dev, f, NULL);
        }
        for (uint32_t i = 1; i < d->mems.cap; i++) {
            uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)d->mems.items[i];
            if (mr) destroy_mem_rec_locked(d, mr);
        }
        if (d->bcn) {
            uvk_bcn_destroy(d->bcn);
            d->bcn = NULL;
        }
        for (uint32_t i = 0; i < d->dynr_fb_cnt; i++) {
            if (d->dynr_fbs[i].fb && d->fn.vkDestroyFramebuffer)
                d->fn.vkDestroyFramebuffer(d->dev, d->dynr_fbs[i].fb, NULL);
        }
        for (uint32_t i = 0; i < d->dynr_rp_cnt; i++) {
            if (d->dynr_rps[i].rp && d->fn.vkDestroyRenderPass)
                d->fn.vkDestroyRenderPass(d->dev, d->dynr_rps[i].rp, NULL);
        }
        if (d->null_sampler && d->fn.vkDestroySampler) d->fn.vkDestroySampler(d->dev, d->null_sampler, NULL);
        if (d->null_img_view && d->fn.vkDestroyImageView) d->fn.vkDestroyImageView(d->dev, d->null_img_view, NULL);
        if (d->null_img && d->fn.vkDestroyImage) d->fn.vkDestroyImage(d->dev, d->null_img, NULL);
        if (d->null_img_mem && d->fn.vkFreeMemory) d->fn.vkFreeMemory(d->dev, d->null_img_mem, NULL);
        if (d->null_buf_view && d->fn.vkDestroyBufferView) d->fn.vkDestroyBufferView(d->dev, d->null_buf_view, NULL);
        if (d->null_buf && d->fn.vkDestroyBuffer) d->fn.vkDestroyBuffer(d->dev, d->null_buf, NULL);
        if (d->null_buf_mem && d->fn.vkFreeMemory) d->fn.vkFreeMemory(d->dev, d->null_buf_mem, NULL);
        if (d->internal_pool && d->fn.vkDestroyCommandPool) {
            d->fn.vkDestroyCommandPool(d->dev, d->internal_pool, NULL);
        }
        if (d->fn.vkDestroyDevice) d->fn.vkDestroyDevice(d->dev, NULL);
        d->dev = VK_NULL_HANDLE;
    }

    for (uint32_t i = 0; i < d->cb_meta_cap; i++) free(d->cb_metas[i].writes);
    free(d->cb_metas);
    free(d->buf_binds); free(d->bv_bufs);
    free(d->fence_seqs); free(d->sem_metas);
    free(d->img_metas); free(d->iv_metas);
    free(d->dynr_rps); free(d->dynr_fbs);
    tab_free(&d->mems); tab_free(&d->fences); tab_free(&d->sems); tab_free(&d->events);
    tab_free(&d->buffers); tab_free(&d->buf_views); tab_free(&d->images); tab_free(&d->img_views);
    tab_free(&d->samplers); tab_free(&d->shaders); tab_free(&d->ds_layouts); tab_free(&d->pipe_layouts);
    tab_free(&d->pipe_caches); tab_free(&d->render_passes); tab_free(&d->framebuffers);
    tab_free(&d->pipelines); tab_free(&d->desc_pools); tab_free(&d->desc_sets);
    tab_free(&d->query_pools); tab_free(&d->cmd_pools); tab_free(&d->cmd_bufs);
    tab_free(&d->cb_pool_ids);
    tab_free(&d->swapchains);
    pthread_mutex_unlock(&d->mtx);
    pthread_mutex_destroy(&d->mtx);
    free(d);
}

static void ensure_null_desc_resources_locked(uvk_host_dev_t *d) {
    if (!d || d->null_desc_init || !d->dev) return;
    d->null_desc_init = 1;

    /* 1. Zero-filled 256-byte dummy VkBuffer + VkBufferView */
    if (d->fn.vkCreateBuffer && d->fn.vkGetBufferMemoryRequirements &&
        d->fn.vkAllocateMemory && d->fn.vkBindBufferMemory) {
        VkBufferCreateInfo bci = {0};
        bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bci.size = 256;
        bci.usage = VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT | VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                    VK_BUFFER_USAGE_UNIFORM_TEXEL_BUFFER_BIT | VK_BUFFER_USAGE_STORAGE_TEXEL_BUFFER_BIT |
                    VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
                    VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        if (d->fn.vkCreateBuffer(d->dev, &bci, NULL, &d->null_buf) == VK_SUCCESS && d->null_buf) {
            VkMemoryRequirements mr = {0};
            d->fn.vkGetBufferMemoryRequirements(d->dev, d->null_buf, &mr);
            uint32_t mt = UINT32_MAX;
            for (uint32_t i = 0; i < g_vk.mem_props.memoryTypeCount; i++) {
                if ((mr.memoryTypeBits & (1U << i)) &&
                    (g_vk.mem_props.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)) {
                    mt = i;
                    if (g_vk.mem_props.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) break;
                }
            }
            if (mt == UINT32_MAX) {
                for (uint32_t i = 0; i < g_vk.mem_props.memoryTypeCount; i++) {
                    if (mr.memoryTypeBits & (1U << i)) { mt = i; break; }
                }
            }
            if (mt != UINT32_MAX) {
                VkMemoryAllocateInfo mai = {0};
                mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
                mai.allocationSize = mr.size > 256 ? mr.size : 256;
                mai.memoryTypeIndex = mt;
                if (d->fn.vkAllocateMemory(d->dev, &mai, NULL, &d->null_buf_mem) == VK_SUCCESS && d->null_buf_mem) {
                    if ((g_vk.mem_props.memoryTypes[mt].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) &&
                        d->fn.vkMapMemory && d->fn.vkUnmapMemory) {
                        void *p = NULL;
                        if (d->fn.vkMapMemory(d->dev, d->null_buf_mem, 0, 256, 0, &p) == VK_SUCCESS && p) {
                            memset(p, 0, 256);
                            d->fn.vkUnmapMemory(d->dev, d->null_buf_mem);
                        }
                    }
                    if (d->fn.vkBindBufferMemory(d->dev, d->null_buf, d->null_buf_mem, 0) == VK_SUCCESS &&
                        d->fn.vkCreateBufferView) {
                        VkBufferViewCreateInfo bvci = {0};
                        bvci.sType = VK_STRUCTURE_TYPE_BUFFER_VIEW_CREATE_INFO;
                        bvci.buffer = d->null_buf;
                        bvci.format = VK_FORMAT_R8G8B8A8_UNORM;
                        bvci.offset = 0;
                        bvci.range = 256;
                        (void)d->fn.vkCreateBufferView(d->dev, &bvci, NULL, &d->null_buf_view);
                    }
                }
            }
        }
    }

    /* 2. 1x1x1 zero-cleared dummy VkImage + VkImageView in GENERAL layout */
    if (d->fn.vkCreateImage && d->fn.vkGetImageMemoryRequirements &&
        d->fn.vkAllocateMemory && d->fn.vkBindImageMemory && d->fn.vkCreateImageView) {
        VkImageCreateInfo ici = {0};
        ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
        ici.imageType = VK_IMAGE_TYPE_2D;
        ici.format = VK_FORMAT_R8G8B8A8_UNORM;
        ici.extent.width = 1; ici.extent.height = 1; ici.extent.depth = 1;
        ici.mipLevels = 1; ici.arrayLayers = 1;
        ici.samples = VK_SAMPLE_COUNT_1_BIT;
        ici.tiling = VK_IMAGE_TILING_OPTIMAL;
        ici.usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_STORAGE_BIT |
                    VK_IMAGE_USAGE_INPUT_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT;
        ici.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        if (d->fn.vkCreateImage(d->dev, &ici, NULL, &d->null_img) == VK_SUCCESS && d->null_img) {
            VkMemoryRequirements mr = {0};
            d->fn.vkGetImageMemoryRequirements(d->dev, d->null_img, &mr);
            uint32_t mt = UINT32_MAX;
            for (uint32_t i = 0; i < g_vk.mem_props.memoryTypeCount; i++) {
                if (mr.memoryTypeBits & (1U << i)) {
                    mt = i;
                    if (g_vk.mem_props.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) break;
                }
            }
            if (mt != UINT32_MAX) {
                VkMemoryAllocateInfo mai = {0};
                mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
                mai.allocationSize = mr.size;
                mai.memoryTypeIndex = mt;
                if (d->fn.vkAllocateMemory(d->dev, &mai, NULL, &d->null_img_mem) == VK_SUCCESS && d->null_img_mem &&
                    d->fn.vkBindImageMemory(d->dev, d->null_img, d->null_img_mem, 0) == VK_SUCCESS) {
                    VkImageViewCreateInfo ivci = {0};
                    ivci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
                    ivci.image = d->null_img;
                    ivci.viewType = VK_IMAGE_VIEW_TYPE_2D;
                    ivci.format = VK_FORMAT_R8G8B8A8_UNORM;
                    ivci.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
                    ivci.subresourceRange.levelCount = 1;
                    ivci.subresourceRange.layerCount = 1;
                    (void)d->fn.vkCreateImageView(d->dev, &ivci, NULL, &d->null_img_view);

                    /* Transition dummy image UNDEFINED -> GENERAL & clear to 0 */
                    if (d->internal_pool && d->num_queues > 0 && d->queues[0] &&
                        d->fn.vkAllocateCommandBuffers && d->fn.vkBeginCommandBuffer &&
                        d->fn.vkCmdPipelineBarrier && d->fn.vkCmdClearColorImage &&
                        d->fn.vkEndCommandBuffer && d->fn.vkQueueSubmit &&
                        d->fn.vkQueueWaitIdle && d->fn.vkFreeCommandBuffers) {
                        VkCommandBufferAllocateInfo cbai = {0};
                        cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
                        cbai.commandPool = d->internal_pool;
                        cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
                        cbai.commandBufferCount = 1;
                        VkCommandBuffer cb = VK_NULL_HANDLE;
                        if (d->fn.vkAllocateCommandBuffers(d->dev, &cbai, &cb) == VK_SUCCESS && cb) {
                            VkCommandBufferBeginInfo bi = {0};
                            bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
                            bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
                            if (d->fn.vkBeginCommandBuffer(cb, &bi) == VK_SUCCESS) {
                                VkImageMemoryBarrier imb = {0};
                                imb.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
                                imb.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED;
                                imb.newLayout = VK_IMAGE_LAYOUT_GENERAL;
                                imb.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
                                imb.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
                                imb.image = d->null_img;
                                imb.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
                                imb.subresourceRange.levelCount = 1;
                                imb.subresourceRange.layerCount = 1;
                                imb.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                                d->fn.vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
                                                           VK_PIPELINE_STAGE_TRANSFER_BIT, 0,
                                                           0, NULL, 0, NULL, 1, &imb);
                                VkClearColorValue clr;
                                memset(&clr, 0, sizeof(clr));
                                d->fn.vkCmdClearColorImage(cb, d->null_img, VK_IMAGE_LAYOUT_GENERAL,
                                                           &clr, 1, &imb.subresourceRange);
                                imb.oldLayout = VK_IMAGE_LAYOUT_GENERAL;
                                imb.newLayout = VK_IMAGE_LAYOUT_GENERAL;
                                imb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
                                imb.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT;
                                d->fn.vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                                           VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0,
                                                           0, NULL, 0, NULL, 1, &imb);
                                (void)d->fn.vkEndCommandBuffer(cb);
                                VkSubmitInfo si = {0};
                                si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
                                si.commandBufferCount = 1;
                                si.pCommandBuffers = &cb;
                                if (d->fn.vkQueueSubmit(d->queues[0], 1, &si, VK_NULL_HANDLE) == VK_SUCCESS) {
                                    (void)d->fn.vkQueueWaitIdle(d->queues[0]);
                                }
                            }
                            d->fn.vkFreeCommandBuffers(d->dev, d->internal_pool, 1, &cb);
                        }
                    }
                }
            }
        }
    }

    /* 3. Dummy VkSampler */
    if (d->fn.vkCreateSampler) {
        VkSamplerCreateInfo sci = {0};
        sci.sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO;
        sci.magFilter = VK_FILTER_NEAREST;
        sci.minFilter = VK_FILTER_NEAREST;
        sci.mipmapMode = VK_SAMPLER_MIPMAP_MODE_NEAREST;
        sci.addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
        sci.addressModeV = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
        sci.addressModeW = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
        (void)d->fn.vkCreateSampler(d->dev, &sci, NULL, &d->null_sampler);
    }
}

/* -------- Tahap 3C: Lazy BCn context + Image/View metadata + Dynamic Rendering cache -------- */
static uvk_bcn_ctx_t *ensure_bcn_ctx_locked(uvk_host_dev_t *d) {
    if (d->bcn) return d->bcn;
    uvk_bcn_fns_t f = {
        d->fn.vkCreateShaderModule,
        d->fn.vkDestroyShaderModule,
        d->fn.vkCreateDescriptorSetLayout,
        d->fn.vkDestroyDescriptorSetLayout,
        d->fn.vkCreatePipelineLayout,
        d->fn.vkDestroyPipelineLayout,
        d->fn.vkCreateComputePipelines,
        d->fn.vkDestroyPipeline,
        d->fn.vkCreateDescriptorPool,
        d->fn.vkDestroyDescriptorPool,
        d->fn.vkAllocateDescriptorSets,
        d->fn.vkFreeDescriptorSets,
        d->fn.vkUpdateDescriptorSets,
        d->fn.vkCreateImageView,
        d->fn.vkDestroyImageView,
        d->fn.vkCmdPipelineBarrier,
        d->fn.vkCmdBindPipeline,
        d->fn.vkCmdBindDescriptorSets,
        d->fn.vkCmdPushConstants,
        d->fn.vkCmdDispatch,
    };
    d->bcn = uvk_bcn_create(d->dev, &f, g_vk.props.limits.minStorageBufferOffsetAlignment);
    return d->bcn;
}

static void set_img_meta_locked(uvk_host_dev_t *d, uint32_t id, uint32_t w, uint32_t h,
                                uint32_t depth, VkSampleCountFlagBits samples, VkFormat fmt) {
    if (id == 0) return;
    if (id >= d->img_meta_cap) {
        uint32_t ncap = d->img_meta_cap ? d->img_meta_cap : 64U;
        while (ncap <= id) ncap *= 2U;
        uvk_img_meta_t *nm = (uvk_img_meta_t *)realloc(d->img_metas, (size_t)ncap * sizeof(*nm));
        if (!nm) return;
        memset(nm + d->img_meta_cap, 0, (size_t)(ncap - d->img_meta_cap) * sizeof(*nm));
        d->img_metas = nm;
        d->img_meta_cap = ncap;
    }
    d->img_metas[id] = (uvk_img_meta_t){ w ? w : 1U, h ? h : 1U, depth ? depth : 1U,
                                         samples ? samples : VK_SAMPLE_COUNT_1_BIT, fmt, 0U };
}

static const uvk_img_meta_t *get_img_meta_locked(const uvk_host_dev_t *d, uint32_t id) {
    if (id == 0 || id >= d->img_meta_cap) return NULL;
    return &d->img_metas[id];
}

/* -------- Per-memory GPU-write dirty tracking (prevents non-AHB memfd H2G clobber) -------- */
static void set_buf_size_locked(uvk_host_dev_t *d, uint32_t bid, uint64_t sz) {
    if (bid == 0) return;
    if (bid >= d->buf_bind_cap) {
        uint32_t ncap = d->buf_bind_cap ? d->buf_bind_cap : 64U;
        while (ncap <= bid) ncap *= 2U;
        uvk_buf_bind_t *nb = (uvk_buf_bind_t *)realloc(d->buf_binds, (size_t)ncap * sizeof(*nb));
        if (!nb) return;
        memset(nb + d->buf_bind_cap, 0, (size_t)(ncap - d->buf_bind_cap) * sizeof(*nb));
        d->buf_binds = nb;
        d->buf_bind_cap = ncap;
    }
    d->buf_binds[bid] = (uvk_buf_bind_t){ 0U, 0ULL, sz };
}

static void set_buf_bind_locked(uvk_host_dev_t *d, uint32_t bid, uint32_t mid, uint64_t off) {
    if (bid == 0 || bid >= d->buf_bind_cap) return;
    d->buf_binds[bid].mem_id = mid;
    d->buf_binds[bid].offset = off;
}

static void set_bv_buf_locked(uvk_host_dev_t *d, uint32_t bvid, uint32_t bid) {
    if (bvid == 0) return;
    if (bvid >= d->bv_buf_cap) {
        uint32_t ncap = d->bv_buf_cap ? d->bv_buf_cap : 64U;
        while (ncap <= bvid) ncap *= 2U;
        uint32_t *nb = (uint32_t *)realloc(d->bv_bufs, (size_t)ncap * sizeof(*nb));
        if (!nb) return;
        memset(nb + d->bv_buf_cap, 0, (size_t)(ncap - d->bv_buf_cap) * sizeof(*nb));
        d->bv_bufs = nb;
        d->bv_buf_cap = ncap;
    }
    d->bv_bufs[bvid] = bid;
}

static void mark_buf_shader_bound_locked(uvk_host_dev_t *d, uint32_t bid) {
    if (bid == 0 || bid >= d->buf_bind_cap) return;
    uint32_t mid = d->buf_binds[bid].mem_id;
    uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)tab_get(&d->mems, mid);
    if (mr) mr->shader_bound = 1U;
}

static void mark_iv_shader_bound_locked(uvk_host_dev_t *d, uint32_t ivid) {
    if (ivid == 0 || ivid >= d->iv_meta_cap) return;
    uint32_t iid = d->iv_metas[ivid].img_id;
    if (iid == 0 || iid >= d->img_meta_cap) return;
    uint32_t mid = d->img_metas[iid].mem_id;
    uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)tab_get(&d->mems, mid);
    if (mr) mr->shader_bound = 1U;
}

static void set_fence_seq_locked(uvk_host_dev_t *d, uint32_t fid, uint64_t seq) {
    if (fid == 0) return;
    if (fid >= d->fence_seq_cap) {
        uint32_t ncap = d->fence_seq_cap ? d->fence_seq_cap : 64U;
        while (ncap <= fid) ncap *= 2U;
        uint64_t *nf = (uint64_t *)realloc(d->fence_seqs, (size_t)ncap * sizeof(*nf));
        if (!nf) return;
        memset(nf + d->fence_seq_cap, 0, (size_t)(ncap - d->fence_seq_cap) * sizeof(*nf));
        d->fence_seqs = nf;
        d->fence_seq_cap = ncap;
    }
    d->fence_seqs[fid] = seq;
}

static uint64_t get_fence_seq_locked(const uvk_host_dev_t *d, uint32_t fid) {
    if (fid == 0 || fid >= d->fence_seq_cap) return 0ULL;
    return d->fence_seqs[fid];
}

static void set_sem_sig_locked(uvk_host_dev_t *d, uint32_t sid, uint64_t val, uint64_t seq) {
    if (sid == 0) return;
    if (sid >= d->sem_meta_cap) {
        uint32_t ncap = d->sem_meta_cap ? d->sem_meta_cap : 64U;
        while (ncap <= sid) ncap *= 2U;
        uvk_sem_meta_t *ns = (uvk_sem_meta_t *)realloc(d->sem_metas, (size_t)ncap * sizeof(*ns));
        if (!ns) return;
        memset(ns + d->sem_meta_cap, 0, (size_t)(ncap - d->sem_meta_cap) * sizeof(*ns));
        d->sem_metas = ns;
        d->sem_meta_cap = ncap;
    }
    if (val >= d->sem_metas[sid].last_sig_val) {
        d->sem_metas[sid].last_sig_val = val;
        d->sem_metas[sid].last_sig_seq = seq;
    }
}

static uint64_t get_sem_completed_seq_locked(const uvk_host_dev_t *d, uint32_t sid, uint64_t cur_val) {
    if (sid == 0 || sid >= d->sem_meta_cap) return 0ULL;
    if (d->sem_metas[sid].last_sig_seq > 0 && cur_val >= d->sem_metas[sid].last_sig_val)
        return d->sem_metas[sid].last_sig_seq;
    return 0ULL;
}

static uvk_cb_meta_t *ensure_cb_meta_locked(uvk_host_dev_t *d, uint32_t cbid) {
    if (cbid == 0) return NULL;
    if (cbid >= d->cb_meta_cap) {
        uint32_t ncap = d->cb_meta_cap ? d->cb_meta_cap : 64U;
        while (ncap <= cbid) ncap *= 2U;
        uvk_cb_meta_t *nc = (uvk_cb_meta_t *)realloc(d->cb_metas, (size_t)ncap * sizeof(*nc));
        if (!nc) return NULL;
        memset(nc + d->cb_meta_cap, 0, (size_t)(ncap - d->cb_meta_cap) * sizeof(*nc));
        d->cb_metas = nc;
        d->cb_meta_cap = ncap;
    }
    return &d->cb_metas[cbid];
}

static void cb_meta_clear_locked(uvk_host_dev_t *d, uint32_t cbid) {
    if (cbid == 0 || cbid >= d->cb_meta_cap) return;
    d->cb_metas[cbid].write_cnt = 0;
    d->cb_metas[cbid].has_shader_write = 0;
    d->cb_metas[cbid].has_img_write = 0;
}

static void cb_meta_clear_pool_locked(uvk_host_dev_t *d, uint32_t cpid) {
    uint32_t lim = d->cb_meta_cap < d->cb_pool_ids.cap ? d->cb_meta_cap : d->cb_pool_ids.cap;
    for (uint32_t i = 1; i < lim; i++) {
        if ((uint32_t)d->cb_pool_ids.items[i] == cpid) cb_meta_clear_locked(d, i);
    }
}

static void cb_add_mem_write_locked(uvk_host_dev_t *d, uint32_t cbid, uint32_t mid, uint64_t lo, uint64_t hi) {
    uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)tab_get(&d->mems, mid);
    if (!mr || mr->zero_copy || !mr->shm_ptr) return;
    if (lo >= mr->size) return;
    if (hi == VK_WHOLE_SIZE || hi > mr->size) hi = mr->size;
    if (hi <= lo) return;
    uvk_cb_meta_t *cm = ensure_cb_meta_locked(d, cbid);
    if (!cm) return;
    for (uint32_t i = 0; i < cm->write_cnt; i++) {
        if (cm->writes[i].mem_id == mid) {
            if (lo < cm->writes[i].lo) cm->writes[i].lo = lo;
            if (hi > cm->writes[i].hi) cm->writes[i].hi = hi;
            return;
        }
    }
    if (cm->write_cnt >= cm->write_cap) {
        uint32_t ncap = cm->write_cap ? cm->write_cap * 2U : 8U;
        uvk_cb_write_t *nw = (uvk_cb_write_t *)realloc(cm->writes, (size_t)ncap * sizeof(*nw));
        if (!nw) return;
        cm->writes = nw;
        cm->write_cap = ncap;
    }
    cm->writes[cm->write_cnt++] = (uvk_cb_write_t){ mid, lo, hi };
}

static void cb_add_buf_write_locked(uvk_host_dev_t *d, uint32_t cbid, uint32_t bid, uint64_t off, uint64_t sz) {
    if (bid == 0 || bid >= d->buf_bind_cap) return;
    const uvk_buf_bind_t *bb = &d->buf_binds[bid];
    if (bb->mem_id == 0 || off >= bb->size) return;
    uint64_t end = (sz == VK_WHOLE_SIZE || sz > bb->size - off) ? bb->size : (off + sz);
    cb_add_mem_write_locked(d, cbid, bb->mem_id, bb->offset + off, bb->offset + end);
}

static void cb_mark_flags_locked(uvk_host_dev_t *d, uint32_t cbid, uint8_t shader_w, uint8_t img_w) {
    uvk_cb_meta_t *cm = ensure_cb_meta_locked(d, cbid);
    if (!cm) return;
    if (shader_w) cm->has_shader_write = 1;
    if (img_w) cm->has_img_write = 1;
}

static void cb_merge_secondary_locked(uvk_host_dev_t *d, uint32_t cbid, uint32_t sub_id) {
    if (sub_id == 0 || sub_id >= d->cb_meta_cap || sub_id == cbid) return;
    const uvk_cb_meta_t *sm = &d->cb_metas[sub_id];
    if (sm->has_shader_write || sm->has_img_write)
        cb_mark_flags_locked(d, cbid, sm->has_shader_write, sm->has_img_write);
    for (uint32_t i = 0; i < sm->write_cnt; i++) {
        cb_add_mem_write_locked(d, cbid, sm->writes[i].mem_id, sm->writes[i].lo, sm->writes[i].hi);
    }
}

static uint64_t uvk_fmt_max_bpp(VkFormat f) {
    switch ((uint32_t)f) {
    case VK_FORMAT_R8_UNORM: case VK_FORMAT_R8_SNORM: case VK_FORMAT_R8_UINT:
    case VK_FORMAT_R8_SINT: case VK_FORMAT_R8_SRGB: case VK_FORMAT_S8_UINT:
        return 1ULL;
    case VK_FORMAT_R8G8_UNORM: case VK_FORMAT_R8G8_SNORM: case VK_FORMAT_R8G8_UINT:
    case VK_FORMAT_R8G8_SINT: case VK_FORMAT_R8G8_SRGB:
    case VK_FORMAT_R16_UNORM: case VK_FORMAT_R16_SNORM: case VK_FORMAT_R16_UINT:
    case VK_FORMAT_R16_SINT: case VK_FORMAT_R16_SFLOAT: case VK_FORMAT_D16_UNORM:
    case VK_FORMAT_R5G6B5_UNORM_PACK16: case VK_FORMAT_B5G6R5_UNORM_PACK16:
    case VK_FORMAT_R4G4B4A4_UNORM_PACK16: case VK_FORMAT_B4G4R4A4_UNORM_PACK16:
    case VK_FORMAT_A1R5G5B5_UNORM_PACK16: case VK_FORMAT_R5G5B5A1_UNORM_PACK16:
        return 2ULL;
    case VK_FORMAT_R8G8B8A8_UNORM: case VK_FORMAT_R8G8B8A8_SNORM: case VK_FORMAT_R8G8B8A8_UINT:
    case VK_FORMAT_R8G8B8A8_SINT: case VK_FORMAT_R8G8B8A8_SRGB:
    case VK_FORMAT_B8G8R8A8_UNORM: case VK_FORMAT_B8G8R8A8_SNORM: case VK_FORMAT_B8G8R8A8_UINT:
    case VK_FORMAT_B8G8R8A8_SINT: case VK_FORMAT_B8G8R8A8_SRGB:
    case VK_FORMAT_A8B8G8R8_UNORM_PACK32: case VK_FORMAT_A8B8G8R8_SRGB_PACK32:
    case VK_FORMAT_A2R10G10B10_UNORM_PACK32: case VK_FORMAT_A2B10G10R10_UNORM_PACK32:
    case VK_FORMAT_R16G16_UNORM: case VK_FORMAT_R16G16_SFLOAT:
    case VK_FORMAT_R32_UINT: case VK_FORMAT_R32_SINT: case VK_FORMAT_R32_SFLOAT:
    case VK_FORMAT_D32_SFLOAT: case VK_FORMAT_D24_UNORM_S8_UINT: case VK_FORMAT_X8_D24_UNORM_PACK32:
    case VK_FORMAT_B10G11R11_UFLOAT_PACK32: case VK_FORMAT_E5B9G9R9_UFLOAT_PACK32:
        return 4ULL;
    case VK_FORMAT_R16G16B16A16_UNORM: case VK_FORMAT_R16G16B16A16_SNORM:
    case VK_FORMAT_R16G16B16A16_UINT: case VK_FORMAT_R16G16B16A16_SINT:
    case VK_FORMAT_R16G16B16A16_SFLOAT: case VK_FORMAT_R32G32_UINT:
    case VK_FORMAT_R32G32_SINT: case VK_FORMAT_R32G32_SFLOAT:
    case VK_FORMAT_D32_SFLOAT_S8_UINT:
        return 8ULL;
    default:
        return 16ULL;
    }
}

static void mark_mem_dirty_locked(uvk_host_dev_t *d, uint32_t mid, uint64_t lo, uint64_t hi) {
    uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)tab_get(&d->mems, mid);
    if (!mr || mr->zero_copy || !mr->shm_ptr) return;
    if (lo >= mr->size) return;
    if (hi == VK_WHOLE_SIZE || hi > mr->size) hi = mr->size;
    if (hi <= lo) return;
    if (!mr->gpu_dirty) {
        mr->gpu_dirty = 1U;
        mr->dirty_lo = lo;
        mr->dirty_hi = hi;
    } else {
        if (lo < mr->dirty_lo) mr->dirty_lo = lo;
        if (hi > mr->dirty_hi) mr->dirty_hi = hi;
    }
    mr->dirty_seq = d->submit_seq;
}

static void apply_cb_writes_locked(uvk_host_dev_t *d, uint32_t cbid) {
    if (cbid == 0 || cbid >= d->cb_meta_cap) return;
    const uvk_cb_meta_t *cm = &d->cb_metas[cbid];
    for (uint32_t i = 0; i < cm->write_cnt; i++) {
        mark_mem_dirty_locked(d, cm->writes[i].mem_id, cm->writes[i].lo, cm->writes[i].hi);
    }
    if (cm->has_shader_write || cm->has_img_write) {
        for (uint32_t i = 1; i < d->mems.cap; i++) {
            uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)d->mems.items[i];
            if (!mr || mr->zero_copy || !mr->shm_ptr) continue;
            if ((cm->has_shader_write && mr->shader_bound) ||
                (cm->has_img_write && mr->img_bound)) {
                mark_mem_dirty_locked(d, i, 0ULL, mr->size);
            }
        }
    }
}

static void set_iv_meta_locked(uvk_host_dev_t *d, uint32_t id, uint32_t img_id,
                               VkFormat fmt, uint32_t base_mip, uint32_t layer_count) {
    if (id == 0) return;
    if (id >= d->iv_meta_cap) {
        uint32_t ncap = d->iv_meta_cap ? d->iv_meta_cap : 64U;
        while (ncap <= id) ncap *= 2U;
        uvk_iv_meta_t *nm = (uvk_iv_meta_t *)realloc(d->iv_metas, (size_t)ncap * sizeof(*nm));
        if (!nm) return;
        memset(nm + d->iv_meta_cap, 0, (size_t)(ncap - d->iv_meta_cap) * sizeof(*nm));
        d->iv_metas = nm;
        d->iv_meta_cap = ncap;
    }
    d->iv_metas[id] = (uvk_iv_meta_t){ img_id, fmt, base_mip, layer_count ? layer_count : 1U };
}

static const uvk_iv_meta_t *get_iv_meta_locked(const uvk_host_dev_t *d, uint32_t id) {
    if (id == 0 || id >= d->iv_meta_cap) return NULL;
    return &d->iv_metas[id];
}

static void dynr_invalidate_iv_locked(uvk_host_dev_t *d, VkImageView iv) {
    if (!iv || d->dynr_fb_cnt == 0) return;
    uint32_t w = 0;
    for (uint32_t i = 0; i < d->dynr_fb_cnt; i++) {
        int hit = 0;
        for (uint32_t j = 0; j < d->dynr_fbs[i].att_cnt; j++) {
            if (d->dynr_fbs[i].ivs[j] == iv) { hit = 1; break; }
        }
        if (hit) {
            if (d->dynr_fbs[i].fb && d->fn.vkDestroyFramebuffer)
                d->fn.vkDestroyFramebuffer(d->dev, d->dynr_fbs[i].fb, NULL);
        } else {
            d->dynr_fbs[w++] = d->dynr_fbs[i];
        }
    }
    d->dynr_fb_cnt = w;
}

static VkRenderPass dynr_get_rp_locked(uvk_host_dev_t *d, const uvk_dynr_rp_key_t *key) {
    for (uint32_t i = 0; i < d->dynr_rp_cnt; i++) {
        if (memcmp(&d->dynr_rps[i].key, key, sizeof(*key)) == 0) return d->dynr_rps[i].rp;
    }
    VkAttachmentDescription atts[17];
    VkAttachmentReference col_refs[8];
    VkAttachmentReference res_refs[8];
    VkAttachmentReference ds_ref = { VK_ATTACHMENT_UNUSED, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL };
    uint32_t att_cnt = 0;
    int any_resolve = 0;
    VkSampleCountFlagBits smp = key->samples ? (VkSampleCountFlagBits)key->samples : VK_SAMPLE_COUNT_1_BIT;

    for (uint32_t i = 0; i < key->color_cnt && i < 8; i++) {
        if (key->color_fmts[i] == VK_FORMAT_UNDEFINED) {
            col_refs[i] = (VkAttachmentReference){ VK_ATTACHMENT_UNUSED, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL };
            res_refs[i] = (VkAttachmentReference){ VK_ATTACHMENT_UNUSED, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL };
            continue;
        }
        VkAttachmentDescription *a = &atts[att_cnt];
        memset(a, 0, sizeof(*a));
        a->format = key->color_fmts[i];
        a->samples = smp;
        a->loadOp = (VkAttachmentLoadOp)key->color_load[i];
        a->storeOp = (VkAttachmentStoreOp)key->color_store[i];
        a->stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        a->stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        a->initialLayout = key->color_lay[i] ? key->color_lay[i] : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
        a->finalLayout = a->initialLayout;
        col_refs[i] = (VkAttachmentReference){ att_cnt, a->initialLayout };
        att_cnt++;

        if (key->color_has_res[i]) {
            any_resolve = 1;
            VkAttachmentDescription *ra = &atts[att_cnt];
            memset(ra, 0, sizeof(*ra));
            ra->format = key->color_fmts[i];
            ra->samples = VK_SAMPLE_COUNT_1_BIT;
            ra->loadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
            ra->storeOp = VK_ATTACHMENT_STORE_OP_STORE;
            ra->stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
            ra->stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
            ra->initialLayout = key->color_res_lay[i] ? key->color_res_lay[i] : VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
            ra->finalLayout = ra->initialLayout;
            res_refs[i] = (VkAttachmentReference){ att_cnt, ra->initialLayout };
            att_cnt++;
        } else {
            res_refs[i] = (VkAttachmentReference){ VK_ATTACHMENT_UNUSED, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL };
        }
    }

    int has_ds = (key->ds_fmt != VK_FORMAT_UNDEFINED);
    if (has_ds) {
        VkAttachmentDescription *da = &atts[att_cnt];
        memset(da, 0, sizeof(*da));
        da->format = key->ds_fmt;
        da->samples = smp;
        da->loadOp = (VkAttachmentLoadOp)key->d_load;
        da->storeOp = (VkAttachmentStoreOp)key->d_store;
        da->stencilLoadOp = (VkAttachmentLoadOp)key->s_load;
        da->stencilStoreOp = (VkAttachmentStoreOp)key->s_store;
        da->initialLayout = key->ds_lay ? key->ds_lay : VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
        da->finalLayout = da->initialLayout;
        ds_ref = (VkAttachmentReference){ att_cnt, da->initialLayout };
        att_cnt++;
    }

    VkSubpassDescription sub = {0};
    sub.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    sub.colorAttachmentCount = key->color_cnt;
    sub.pColorAttachments = key->color_cnt ? col_refs : NULL;
    sub.pResolveAttachments = any_resolve ? res_refs : NULL;
    sub.pDepthStencilAttachment = has_ds ? &ds_ref : NULL;

    VkRenderPassMultiviewCreateInfo mv = {0};
    uint32_t vm = key->view_mask;
    VkRenderPassCreateInfo rpci = {0};
    rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
    if (vm != 0) {
        mv.sType = VK_STRUCTURE_TYPE_RENDER_PASS_MULTIVIEW_CREATE_INFO;
        mv.subpassCount = 1;
        mv.pViewMasks = &vm;
        rpci.pNext = &mv;
    }
    rpci.attachmentCount = att_cnt;
    rpci.pAttachments = att_cnt ? atts : NULL;
    rpci.subpassCount = 1;
    rpci.pSubpasses = &sub;

    VkRenderPass rp = VK_NULL_HANDLE;
    if (d->fn.vkCreateRenderPass(d->dev, &rpci, NULL, &rp) != VK_SUCCESS || !rp) return VK_NULL_HANDLE;
    if (d->dynr_rp_cnt == d->dynr_rp_cap) {
        uint32_t ncap = d->dynr_rp_cap ? d->dynr_rp_cap * 2U : 32U;
        uvk_dynr_rp_entry_t *nr = (uvk_dynr_rp_entry_t *)realloc(d->dynr_rps, (size_t)ncap * sizeof(*nr));
        if (!nr) { d->fn.vkDestroyRenderPass(d->dev, rp, NULL); return VK_NULL_HANDLE; }
        d->dynr_rps = nr;
        d->dynr_rp_cap = ncap;
    }
    d->dynr_rps[d->dynr_rp_cnt++] = (uvk_dynr_rp_entry_t){ *key, rp };
    return rp;
}

static VkFramebuffer dynr_get_fb_locked(uvk_host_dev_t *d, VkRenderPass rp,
                                        uint32_t w, uint32_t h, uint32_t layers,
                                        uint32_t att_cnt, const VkImageView *ivs) {
    for (uint32_t i = 0; i < d->dynr_fb_cnt; i++) {
        uvk_dynr_fb_entry_t *e = &d->dynr_fbs[i];
        if (e->rp == rp && e->w == w && e->h == h && e->layers == layers && e->att_cnt == att_cnt &&
            (att_cnt == 0 || memcmp(e->ivs, ivs, (size_t)att_cnt * sizeof(VkImageView)) == 0)) {
            return e->fb;
        }
    }
    VkFramebufferCreateInfo fbci = {0};
    fbci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
    fbci.renderPass = rp;
    fbci.attachmentCount = att_cnt;
    fbci.pAttachments = att_cnt ? ivs : NULL;
    fbci.width = w ? w : 1U;
    fbci.height = h ? h : 1U;
    fbci.layers = layers ? layers : 1U;
    VkFramebuffer fb = VK_NULL_HANDLE;
    if (d->fn.vkCreateFramebuffer(d->dev, &fbci, NULL, &fb) != VK_SUCCESS || !fb) return VK_NULL_HANDLE;
    if (d->dynr_fb_cnt >= 64U) {
        if (d->dynr_fbs[0].fb && d->fn.vkDestroyFramebuffer)
            d->fn.vkDestroyFramebuffer(d->dev, d->dynr_fbs[0].fb, NULL);
        memmove(&d->dynr_fbs[0], &d->dynr_fbs[1], (size_t)(d->dynr_fb_cnt - 1U) * sizeof(uvk_dynr_fb_entry_t));
        d->dynr_fb_cnt--;
    } else if (d->dynr_fb_cnt == d->dynr_fb_cap) {
        uint32_t ncap = d->dynr_fb_cap ? d->dynr_fb_cap * 2U : 32U;
        uvk_dynr_fb_entry_t *nf = (uvk_dynr_fb_entry_t *)realloc(d->dynr_fbs, (size_t)ncap * sizeof(*nf));
        if (!nf) { d->fn.vkDestroyFramebuffer(d->dev, fb, NULL); return VK_NULL_HANDLE; }
        d->dynr_fbs = nf;
        d->dynr_fb_cap = ncap;
    }
    uvk_dynr_fb_entry_t *ent = &d->dynr_fbs[d->dynr_fb_cnt++];
    memset(ent, 0, sizeof(*ent));
    ent->rp = rp; ent->w = w; ent->h = h; ent->layers = layers; ent->att_cnt = att_cnt;
    if (att_cnt > 0) memcpy(ent->ivs, ivs, (size_t)att_cnt * sizeof(VkImageView));
    ent->fb = fb;
    return fb;
}

void ugpu_host_vk_gc_pid(int32_t pid) {
    if (pid <= 0) return;
    uvk_host_dev_t *to_free[UVK_MAX_DEVICES];
    int n = 0;
    pthread_mutex_lock(&g_vk_mtx);
    if (g_vk.available) {
        for (int i = 0; i < UVK_MAX_DEVICES; i++) {
            if (g_vk.devs[i] && g_vk.devs[i]->owner_pid == pid) {
                to_free[n++] = g_vk.devs[i];
                g_vk.devs[i] = NULL;
            }
        }
    }
    pthread_mutex_unlock(&g_vk_mtx);
    for (int i = 0; i < n; i++) destroy_dev_full(to_free[i]);
}

/* -------- Memory sync helpers (Guest memfd <-> Host VkDeviceMemory) -------- */
static void align_non_coherent_range(uint64_t mem_sz, uint64_t off, uint64_t len,
                                     uint64_t *out_off, uint64_t *out_sz) {
    uint64_t atom = g_vk.non_coherent_atom;
    uint64_t aoff = (off / atom) * atom;
    uint64_t end = off + len;
    if (end >= mem_sz) {
        *out_off = aoff;
        *out_sz = VK_WHOLE_SIZE;
    } else {
        uint64_t aend = ((end + atom - 1ULL) / atom) * atom;
        if (aend >= mem_sz) {
            *out_off = aoff;
            *out_sz = VK_WHOLE_SIZE;
        } else {
            *out_off = aoff;
            *out_sz = aend - aoff;
        }
    }
}

static VkResult sync_g2h_locked(uvk_host_dev_t *d, const uvk_mem_range_t *ranges, uint32_t count) {
    VkResult res = VK_SUCCESS;
    for (uint32_t i = 0; i < count; i++) {
        uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)tab_get(&d->mems, ranges[i].mem_id);
        if (!mr || !mr->host_ptr) continue;
        if (!mr->zero_copy && !mr->shm_ptr) continue;
        uint64_t off = ranges[i].offset;
        if (off >= mr->size) continue;
        uint64_t sz = ranges[i].size;
        if (sz == VK_WHOLE_SIZE || sz > mr->size - off) sz = mr->size - off;
        if (sz == 0) continue;
        if (!mr->zero_copy) {
            memcpy((uint8_t *)mr->host_ptr + off, (const uint8_t *)mr->shm_ptr + off, (size_t)sz);
        }
        if (!mr->host_coherent && d->fn.vkFlushMappedMemoryRanges) {
            VkMappedMemoryRange mmr = {0};
            mmr.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
            mmr.memory = mr->mem;
            align_non_coherent_range(mr->size, off, sz, &mmr.offset, &mmr.size);
            VkResult r = d->fn.vkFlushMappedMemoryRanges(d->dev, 1, &mmr);
            if (r != VK_SUCCESS && res == VK_SUCCESS) res = r;
        }
    }
    return res;
}

static VkResult sync_h2g_locked(uvk_host_dev_t *d, const uvk_mem_range_t *ranges, uint32_t count,
                                int is_explicit, uint64_t completed_seq) {
    VkResult res = VK_SUCCESS;
    for (uint32_t i = 0; i < count; i++) {
        uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)tab_get(&d->mems, ranges[i].mem_id);
        if (!mr || !mr->host_ptr) continue;
        if (!mr->zero_copy && !mr->shm_ptr) continue;
        uint64_t off = ranges[i].offset;
        if (off >= mr->size) continue;
        uint64_t sz = ranges[i].size;
        if (sz == VK_WHOLE_SIZE || sz > mr->size - off) sz = mr->size - off;
        if (sz == 0) continue;
        if (!is_explicit && !mr->zero_copy) {
            if (!mr->gpu_dirty) continue;
            uint64_t end = off + sz;
            if (mr->dirty_lo > off) off = mr->dirty_lo;
            if (mr->dirty_hi < end) end = mr->dirty_hi;
            if (end <= off) {
                if (completed_seq >= mr->dirty_seq) mr->gpu_dirty = 0U;
                continue;
            }
            sz = end - off;
        }
        if (!mr->host_coherent && d->fn.vkInvalidateMappedMemoryRanges) {
            VkMappedMemoryRange mmr = {0};
            mmr.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
            mmr.memory = mr->mem;
            align_non_coherent_range(mr->size, off, sz, &mmr.offset, &mmr.size);
            VkResult r = d->fn.vkInvalidateMappedMemoryRanges(d->dev, 1, &mmr);
            if (r != VK_SUCCESS && res == VK_SUCCESS) res = r;
        }
        if (!mr->zero_copy) {
            memcpy((uint8_t *)mr->shm_ptr + off, (const uint8_t *)mr->host_ptr + off, (size_t)sz);
            if (!is_explicit && completed_seq >= mr->dirty_seq) {
                mr->gpu_dirty = 0U;
            } else if (is_explicit && mr->gpu_dirty && off <= mr->dirty_lo && off + sz >= mr->dirty_hi) {
                mr->gpu_dirty = 0U;
            }
        }
    }
    return res;
}

static uint32_t find_mem_type(uint32_t type_bits, VkMemoryPropertyFlags req, VkMemoryPropertyFlags pref) {
    uint32_t fallback = UINT32_MAX;
    for (uint32_t i = 0; i < g_vk.mem_props.memoryTypeCount; i++) {
        if (!(type_bits & (1U << i))) continue;
        VkMemoryPropertyFlags f = g_vk.mem_props.memoryTypes[i].propertyFlags;
        if ((f & req) != req) continue;
        if ((f & pref) == pref) return i;
        if (fallback == UINT32_MAX) fallback = i;
    }
    return fallback;
}

static inline uint32_t vk_host_to_guest_mem_bits(uint32_t host_bits) {
    if (!g_vk.virt_dev_local) return host_bits;
    uint32_t gbits = host_bits << 1;
    if (host_bits & (1U << g_vk.virt_dev_host_mt)) gbits |= 1U;
    return gbits;
}

/*
 * SPIR-V Geometry/Tessellation BuiltIn Block Wrapper & MultiViewport Stripper:
 *   1. Strips unused OpCapability MultiViewport (54) when host has multiViewport=false
 *      (emitted unconditionally by Mesa Zink's quad-emulation GS).
 *   2. Wraps bare OpDecorate %var BuiltIn Position/PointSize variables in Geometry/
 *      Tessellation shaders into standard gl_PerVertex Block structs. Required by ARM
 *      Mali proprietary Vulkan drivers (r25-r32+) which dereference NULL+0x40 when a
 *      Geometry Shader declares bare BuiltIn Position outside a Block struct, and 100%
 *      valid per Vulkan 1.0-1.4 spec on all GPUs.
 */
static uint32_t *vk_patch_spirv_for_host(const uint32_t *src, uint32_t csz, uint32_t *out_sz) {
    *out_sz = csz;
    uint32_t *fallback = (uint32_t *)malloc(csz);
    if (!fallback) return NULL;
    memcpy(fallback, src, csz);
    if (csz < 20 || (csz & 3U) != 0 || src[0] != 0x07230203U) return fallback;

    uint32_t nw = csz / 4U;
    uint32_t bound = src[3];
    if (bound == 0 || bound > 262144U) return fallback;

    int is_gs_or_tess = 0;
    int has_mv_cap = 0;
    int has_demote_cap = 0;
    int has_demote_op = 0;
    uint32_t i32_type_id = 0;
    uint32_t spv_ver = src[1];
    uint32_t max_host_spv = (g_vk.raw_api_version >= VK_API_VERSION_1_3) ? 0x00010600U :
                            (g_vk.raw_api_version >= VK_API_VERSION_1_2) ? 0x00010500U :
                            (host_supports_ext("VK_KHR_spirv_1_4") ? 0x00010400U : 0x00010300U);
    int clamp_ver = (spv_ver > max_host_spv) ? 1 : 0;

    typedef struct {
        uint32_t var_id;
        uint32_t builtin;       /* 0 = Position, 1 = PointSize */
        uint32_t storage_class; /* 1 = Input, 3 = Output */
        uint32_t orig_ptr_t;
        uint32_t pointee_t;
        uint32_t elem_t;
        uint32_t arr_len_id;    /* non-zero for Input array */
        uint32_t blk_t;
        uint32_t arr_t;
        uint32_t new_ptr_t;
    } spv_wrap_t;
    spv_wrap_t wraps[8];
    uint32_t nwraps = 0;

    /* Pass 1: detect stage, MultiViewport cap, existing i32 type, and bare BuiltIn Position/PointSize */
    uint32_t wi = 5;
    while (wi < nw) {
        uint32_t wc = src[wi] >> 16;
        uint32_t op = src[wi] & 0xFFFFU;
        if (wc == 0 || wi + wc > nw) return fallback;
        if (op == 17U && wc == 2U && src[wi + 1] == 54U) {
            has_mv_cap = 1;
        } else if (op == 17U && wc == 2U && src[wi + 1] == 5342U) {
            has_demote_cap = 1;
        } else if (op == 5340U && wc == 1U) {
            has_demote_op = 1;
        } else if (op == 15U && wc >= 3U) {
            uint32_t model = src[wi + 1];
            if (model == 1U || model == 2U || model == 3U) is_gs_or_tess = 1;
        } else if (op == 71U && wc == 4U && src[wi + 2] == 11U &&
                   (src[wi + 3] == 0U || src[wi + 3] == 1U)) {
            if (nwraps < 8) {
                memset(&wraps[nwraps], 0, sizeof(wraps[nwraps]));
                wraps[nwraps].var_id = src[wi + 1];
                wraps[nwraps].builtin = src[wi + 3];
                nwraps++;
            }
        } else if (op == 21U && wc == 4U && src[wi + 2] == 32U && i32_type_id == 0) {
            i32_type_id = src[wi + 1]; /* Reuse first 32-bit int type (signed or unsigned) */
        }
        wi += wc;
    }

    int strip_mv = (!g_vk.features.multiViewport && has_mv_cap);
    int lower_demote = (!g_vk.has_native_demote && (has_demote_cap || has_demote_op));
    if (!is_gs_or_tess) nwraps = 0;

    /* Resolve variable -> pointer -> pointee/array types for candidate bare BuiltIns */
    if (nwraps > 0) {
        /* Pass 1b: find OpVariable for each candidate */
        wi = 5;
        while (wi < nw) {
            uint32_t wc = src[wi] >> 16, op = src[wi] & 0xFFFFU;
            if (op == 59U && wc >= 4U) {
                uint32_t pt = src[wi + 1], vid = src[wi + 2], sc = src[wi + 3];
                if (sc == 1U || sc == 3U) {
                    for (uint32_t k = 0; k < nwraps; k++) {
                        if (wraps[k].var_id == vid) {
                            wraps[k].orig_ptr_t = pt;
                            wraps[k].storage_class = sc;
                        }
                    }
                }
            }
            wi += wc;
        }
        /* Pass 1c: find OpTypePointer */
        wi = 5;
        while (wi < nw) {
            uint32_t wc = src[wi] >> 16, op = src[wi] & 0xFFFFU;
            if (op == 32U && wc == 4U) {
                uint32_t pid = src[wi + 1], sc = src[wi + 2], pointee = src[wi + 3];
                for (uint32_t k = 0; k < nwraps; k++) {
                    if (wraps[k].orig_ptr_t == pid && wraps[k].storage_class == sc) {
                        wraps[k].pointee_t = pointee;
                    }
                }
            }
            wi += wc;
        }
        /* Pass 1d: find OpTypeArray (for Input arrays) vs direct element (for Output) */
        wi = 5;
        while (wi < nw) {
            uint32_t wc = src[wi] >> 16, op = src[wi] & 0xFFFFU;
            if (op == 28U && wc == 4U) {
                uint32_t aid = src[wi + 1], et = src[wi + 2], len = src[wi + 3];
                for (uint32_t k = 0; k < nwraps; k++) {
                    if (wraps[k].storage_class == 1U && wraps[k].pointee_t == aid) {
                        wraps[k].elem_t = et;
                        wraps[k].arr_len_id = len;
                    }
                }
            }
            wi += wc;
        }
        /* Keep only cleanly resolved bare non-struct BuiltIns */
        uint32_t valid = 0;
        for (uint32_t k = 0; k < nwraps; k++) {
            if (wraps[k].storage_class == 1U && wraps[k].elem_t != 0 && wraps[k].arr_len_id != 0) {
                wraps[valid++] = wraps[k];
            } else if (wraps[k].storage_class == 3U && wraps[k].pointee_t != 0) {
                wraps[k].elem_t = wraps[k].pointee_t;
                wraps[valid++] = wraps[k];
            }
        }
        nwraps = valid;
    }

    if (!strip_mv && !lower_demote && !clamp_ver && nwraps == 0) return fallback;

    /* Allocate fresh IDs for Block wrapper types & constant 0 */
    uint32_t new_bound = bound;
    int need_i32_type = (nwraps > 0 && i32_type_id == 0);
    if (need_i32_type) i32_type_id = new_bound++;
    uint32_t c0_id = (nwraps > 0) ? new_bound++ : 0;
    for (uint32_t k = 0; k < nwraps; k++) {
        wraps[k].blk_t = new_bound++;
        if (wraps[k].storage_class == 1U) wraps[k].arr_t = new_bound++;
        wraps[k].new_ptr_t = new_bound++;
    }

    uvk_wr_t out;
    uvk_wr_init(&out, csz + 1024U);
    uvk_wr_bytes(&out, src, 20); /* Header; bound patched at end */

    int emitted_annots = 0;
    int emitted_c0 = 0;
    int in_funcs = 0;
    int skip_dead_block = 0;

    wi = 5;
    while (wi < nw) {
        uint32_t wc = src[wi] >> 16;
        uint32_t op = src[wi] & 0xFFFFU;

        /* 1. Strip unsupported OpCapability MultiViewport / DemoteToHelperInvocation & SPV_EXT_demote */
        if (strip_mv && op == 17U && wc == 2U && src[wi + 1] == 54U) {
            wi += wc;
            continue;
        }
        if (lower_demote && op == 17U && wc == 2U && src[wi + 1] == 5342U) {
            wi += wc;
            continue;
        }
        if (lower_demote && op == 10U && wc >= 2U) {
            const char *ext_s = (const char *)&src[wi + 1];
            size_t max_bytes = (size_t)(wc - 1U) * 4U;
            if (max_bytes >= 35U && strncmp(ext_s, "SPV_EXT_demote_to_helper_invocation", 35U) == 0) {
                wi += wc;
                continue;
            }
        }
        if (skip_dead_block) {
            if (op == 248U /* OpLabel */ || op == 56U /* OpFunctionEnd */) {
                skip_dead_block = 0;
            } else {
                wi += wc;
                continue;
            }
        }
        if (lower_demote && in_funcs && op == 5340U /* OpDemoteToHelperInvocation */ && wc == 1U) {
            uint32_t op_kill = (1U << 16) | 252U;
            uvk_wr_u32(&out, op_kill);
            skip_dead_block = 1;
            wi += wc;
            continue;
        }

        /* 2. Drop bare OpDecorate %var BuiltIn 0/1 for wrapped variables */
        if (nwraps > 0 && op == 71U && wc == 4U && src[wi + 2] == 11U) {
            int drop = 0;
            for (uint32_t k = 0; k < nwraps; k++) {
                if (wraps[k].var_id == src[wi + 1] && wraps[k].builtin == src[wi + 3]) { drop = 1; break; }
            }
            if (drop) { wi += wc; continue; }
        }

        /* 3. Emit Block & MemberDecorate BuiltIn right before first Type/Const/Var/Func instruction */
        if (nwraps > 0 && !emitted_annots &&
            (op == 1U || (op >= 19U && op <= 59U))) {
            emitted_annots = 1;
            for (uint32_t k = 0; k < nwraps; k++) {
                /* OpDecorate %blk_t Block(2) */
                uint32_t d1[3] = { (3U << 16) | 71U, wraps[k].blk_t, 2U };
                uvk_wr_bytes(&out, d1, sizeof(d1));
                /* OpMemberDecorate %blk_t 0 BuiltIn(11) builtin */
                uint32_t d2[5] = { (5U << 16) | 72U, wraps[k].blk_t, 0U, 11U, wraps[k].builtin };
                uvk_wr_bytes(&out, d2, sizeof(d2));
            }
            if (need_i32_type) {
                uint32_t t_i32[4] = { (4U << 16) | 21U, i32_type_id, 32U, 0U };
                uvk_wr_bytes(&out, t_i32, sizeof(t_i32));
                uint32_t c_zero[4] = { (4U << 16) | 43U, i32_type_id, c0_id, 0U };
                uvk_wr_bytes(&out, c_zero, sizeof(c_zero));
                emitted_c0 = 1;
            }
        }

        /* Emit OpConstant 0 right after the existing i32 type declaration */
        if (nwraps > 0 && !emitted_c0 && op == 21U && wc == 4U && src[wi + 1] == i32_type_id) {
            uvk_wr_bytes(&out, src + wi, (size_t)wc * 4U);
            uint32_t c_zero[4] = { (4U << 16) | 43U, i32_type_id, c0_id, 0U };
            uvk_wr_bytes(&out, c_zero, sizeof(c_zero));
            emitted_c0 = 1;
            wi += wc;
            continue;
        }

        if (op == 54U) in_funcs = 1;

        /* 4. Rewrite wrapped OpVariable declarations (emit Block/Array/Pointer types right before) */
        if (nwraps > 0 && !in_funcs && op == 59U && wc >= 4U) {
            int match = -1;
            for (uint32_t k = 0; k < nwraps; k++) {
                if (wraps[k].var_id == src[wi + 2]) { match = (int)k; break; }
            }
            if (match >= 0) {
                spv_wrap_t *w = &wraps[match];
                /* OpTypeStruct %blk_t %elem_t */
                uint32_t st[3] = { (3U << 16) | 30U, w->blk_t, w->elem_t };
                uvk_wr_bytes(&out, st, sizeof(st));
                if (w->storage_class == 1U) {
                    /* OpTypeArray %arr_t %blk_t %arr_len_id */
                    uint32_t ar[4] = { (4U << 16) | 28U, w->arr_t, w->blk_t, w->arr_len_id };
                    uvk_wr_bytes(&out, ar, sizeof(ar));
                    /* OpTypePointer %new_ptr_t Input %arr_t */
                    uint32_t pt[4] = { (4U << 16) | 32U, w->new_ptr_t, 1U, w->arr_t };
                    uvk_wr_bytes(&out, pt, sizeof(pt));
                } else {
                    /* OpTypePointer %new_ptr_t Output %blk_t */
                    uint32_t pt[4] = { (4U << 16) | 32U, w->new_ptr_t, 3U, w->blk_t };
                    uvk_wr_bytes(&out, pt, sizeof(pt));
                }
                /* OpVariable %new_ptr_t %var_id sc [init] */
                uvk_wr_u32(&out, src[wi]);
                uvk_wr_u32(&out, w->new_ptr_t);
                uvk_wr_bytes(&out, src + wi + 2, (size_t)(wc - 2U) * 4U);
                wi += wc;
                continue;
            }
        }

        /* 5. Rewrite function-body accesses to wrapped variables */
        if (nwraps > 0 && in_funcs) {
            if ((op == 65U || op == 66U) && wc >= 4U) {
                /* OpAccessChain / OpInBoundsAccessChain: [hdr, res_t, res_id, base, idx0, ...] */
                uint32_t base = src[wi + 3];
                int match = -1;
                for (uint32_t k = 0; k < nwraps; k++) {
                    if (wraps[k].var_id == base) { match = (int)k; break; }
                }
                if (match >= 0) {
                    spv_wrap_t *w = &wraps[match];
                    uvk_wr_u32(&out, ((wc + 1U) << 16) | op);
                    uvk_wr_u32(&out, src[wi + 1]);
                    uvk_wr_u32(&out, src[wi + 2]);
                    uvk_wr_u32(&out, base);
                    if (w->storage_class == 1U && wc >= 5U) {
                        /* Input array: %base[idx0].member0[rest...] */
                        uvk_wr_u32(&out, src[wi + 4]);
                        uvk_wr_u32(&out, c0_id);
                        if (wc > 5U) uvk_wr_bytes(&out, src + wi + 5, (size_t)(wc - 5U) * 4U);
                    } else {
                        /* Output block: %base.member0[idx0...] */
                        uvk_wr_u32(&out, c0_id);
                        if (wc > 4U) uvk_wr_bytes(&out, src + wi + 4, (size_t)(wc - 4U) * 4U);
                    }
                    wi += wc;
                    continue;
                }
            } else if (op == 62U && wc >= 3U) {
                /* OpStore %ptr %obj [mem_ops...] */
                uint32_t ptr = src[wi + 1];
                int match = -1;
                for (uint32_t k = 0; k < nwraps; k++) {
                    if (wraps[k].storage_class == 3U && wraps[k].var_id == ptr) { match = (int)k; break; }
                }
                if (match >= 0) {
                    uint32_t tmp = new_bound++;
                    uint32_t ac[5] = { (5U << 16) | 65U, wraps[match].orig_ptr_t, tmp, ptr, c0_id };
                    uvk_wr_bytes(&out, ac, sizeof(ac));
                    uvk_wr_u32(&out, src[wi]);
                    uvk_wr_u32(&out, tmp);
                    uvk_wr_bytes(&out, src + wi + 2, (size_t)(wc - 2U) * 4U);
                    wi += wc;
                    continue;
                }
            } else if (op == 61U && wc >= 4U) {
                /* OpLoad %res_t %res_id %ptr [mem_ops...] */
                uint32_t ptr = src[wi + 3];
                int match = -1;
                for (uint32_t k = 0; k < nwraps; k++) {
                    if (wraps[k].storage_class == 3U && wraps[k].var_id == ptr) { match = (int)k; break; }
                }
                if (match >= 0) {
                    uint32_t tmp = new_bound++;
                    uint32_t ac[5] = { (5U << 16) | 65U, wraps[match].orig_ptr_t, tmp, ptr, c0_id };
                    uvk_wr_bytes(&out, ac, sizeof(ac));
                    uvk_wr_u32(&out, src[wi]);
                    uvk_wr_u32(&out, src[wi + 1]);
                    uvk_wr_u32(&out, src[wi + 2]);
                    uvk_wr_u32(&out, tmp);
                    if (wc > 4U) uvk_wr_bytes(&out, src + wi + 4, (size_t)(wc - 4U) * 4U);
                    wi += wc;
                    continue;
                }
            }
        }

        uvk_wr_bytes(&out, src + wi, (size_t)wc * 4U);
        wi += wc;
    }

    if (out.err || !out.buf || out.len < 20) {
        uvk_wr_free(&out);
        return fallback;
    }
    free(fallback);
    if (clamp_ver) memcpy(out.buf + 4, &max_host_spv, 4);
    memcpy(out.buf + 12, &new_bound, 4);
    *out_sz = (uint32_t)out.len;
    return (uint32_t *)out.buf;
}

/* -------- Shader stage deserializer (shared by Graphics & Compute pipelines) -------- */
typedef struct {
    char                      *name;
    VkSpecializationMapEntry  *entries;
    uint8_t                   *spec_data;
    VkSpecializationInfo       spec_info;
} uvk_stage_alloc_t;

static int read_shader_stage(uvk_rd_t *rd, uvk_host_dev_t *d,
                             VkPipelineShaderStageCreateInfo *out, uvk_stage_alloc_t *alloc) {
    memset(out, 0, sizeof(*out));
    memset(alloc, 0, sizeof(*alloc));
    out->sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    out->flags = uvk_rd_u32(rd);
    out->stage = (VkShaderStageFlagBits)uvk_rd_u32(rd);
    uint32_t mod_id = uvk_rd_u32(rd);
    uint32_t name_len = uvk_rd_u32(rd);
    uint32_t has_spec = uvk_rd_u32(rd);
    if (rd->err || name_len > 4096) return -1;

    out->module = (VkShaderModule)tab_get(&d->shaders, mod_id);
    alloc->name = (char *)malloc(name_len + 1U);
    if (!alloc->name) return -1;
    if (uvk_rd_bytes(rd, alloc->name, name_len) != 0) return -1;
    alloc->name[name_len] = '\0';
    out->pName = alloc->name;

    if (has_spec) {
        uint32_t map_cnt = uvk_rd_u32(rd);
        uint32_t data_sz = uvk_rd_u32(rd);
        if (rd->err || map_cnt > 4096 || data_sz > (1U << 20)) return -1;
        if (map_cnt > 0) {
            alloc->entries = (VkSpecializationMapEntry *)malloc((size_t)map_cnt * sizeof(VkSpecializationMapEntry));
            if (!alloc->entries) return -1;
            if (uvk_rd_bytes(rd, alloc->entries, (size_t)map_cnt * sizeof(VkSpecializationMapEntry)) != 0) return -1;
        }
        if (data_sz > 0) {
            alloc->spec_data = (uint8_t *)malloc(data_sz);
            if (!alloc->spec_data) return -1;
            if (uvk_rd_bytes(rd, alloc->spec_data, data_sz) != 0) return -1;
        }
        alloc->spec_info.mapEntryCount = map_cnt;
        alloc->spec_info.pMapEntries = alloc->entries;
        alloc->spec_info.dataSize = data_sz;
        alloc->spec_info.pData = alloc->spec_data;
        out->pSpecializationInfo = &alloc->spec_info;
    }
    return rd->err ? -1 : 0;
}

static void free_stage_alloc(uvk_stage_alloc_t *a) {
    free(a->name);
    free(a->entries);
    free(a->spec_data);
}

/* -------- Command Buffer Stream Replay (all 60 UVK_CMD_* opcodes) -------- */
static VkResult replay_cmd_stream_locked(uvk_host_dev_t *d, VkCommandBuffer cb,
                                         uint32_t cb_id, uint32_t cmd_pool_id, uvk_rd_t *rd) {
    /* Track guest compute bindings so BCn compute decode restores caller compute state transparently */
    VkPipeline last_comp_pipe = VK_NULL_HANDLE;
    VkPipelineLayout last_comp_pl = VK_NULL_HANDLE;
    uint32_t last_comp_first = 0, last_comp_scnt = 0, last_comp_dcnt = 0;
    VkDescriptorSet last_comp_sets[8];
    uint32_t last_comp_dyns[16];
    memset(last_comp_sets, 0, sizeof(last_comp_sets));
    memset(last_comp_dyns, 0, sizeof(last_comp_dyns));
    cb_meta_clear_locked(d, cb_id);

    while (rd->pos < rd->len && !rd->err) {
        uvk_cmd_hdr_t hdr;
        if (uvk_rd_bytes(rd, &hdr, sizeof(hdr)) != 0) break;
        const uint8_t *body = (const uint8_t *)uvk_rd_ptr(rd, hdr.len);
        if (!body) break;
        uvk_rd_t cr;
        uvk_rd_init(&cr, body, hdr.len);

        switch (hdr.op) {
        case UVK_CMD_BIND_PIPELINE: {
            uint32_t bp = uvk_rd_u32(&cr);
            uint32_t pid = uvk_rd_u32(&cr);
            VkPipeline pipe = (VkPipeline)tab_get(&d->pipelines, pid);
            if (!cr.err && d->fn.vkCmdBindPipeline) {
                d->fn.vkCmdBindPipeline(cb, (VkPipelineBindPoint)bp, pipe);
                if (bp == VK_PIPELINE_BIND_POINT_COMPUTE) last_comp_pipe = pipe;
            }
            break;
        }
        case UVK_CMD_SET_VIEWPORT: {
            uint32_t first = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            const VkViewport *vps = (const VkViewport *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkViewport));
            if (!cr.err && vps && d->fn.vkCmdSetViewport) {
                uint32_t max_vp = g_vk.props.limits.maxViewports ? g_vk.props.limits.maxViewports : 1U;
                if (first < max_vp) {
                    uint32_t clamped = (first + cnt > max_vp) ? (max_vp - first) : cnt;
                    if (clamped > 0) d->fn.vkCmdSetViewport(cb, first, clamped, vps);
                }
            }
            break;
        }
        case UVK_CMD_SET_SCISSOR: {
            uint32_t first = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            const VkRect2D *scs = (const VkRect2D *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkRect2D));
            if (!cr.err && scs && d->fn.vkCmdSetScissor) {
                uint32_t max_vp = g_vk.props.limits.maxViewports ? g_vk.props.limits.maxViewports : 1U;
                if (first < max_vp) {
                    uint32_t clamped = (first + cnt > max_vp) ? (max_vp - first) : cnt;
                    if (clamped > 0) d->fn.vkCmdSetScissor(cb, first, clamped, scs);
                }
            }
            break;
        }
        case UVK_CMD_SET_LINE_WIDTH: {
            float w = uvk_rd_f32(&cr);
            if (!cr.err && d->fn.vkCmdSetLineWidth) d->fn.vkCmdSetLineWidth(cb, w);
            break;
        }
        case UVK_CMD_SET_DEPTH_BIAS: {
            float c = uvk_rd_f32(&cr), cl = uvk_rd_f32(&cr), sl = uvk_rd_f32(&cr);
            if (!cr.err && d->fn.vkCmdSetDepthBias) d->fn.vkCmdSetDepthBias(cb, c, cl, sl);
            break;
        }
        case UVK_CMD_SET_BLEND_CONSTANTS: {
            float bc[4];
            if (uvk_rd_bytes(&cr, bc, sizeof(bc)) == 0 && d->fn.vkCmdSetBlendConstants)
                d->fn.vkCmdSetBlendConstants(cb, bc);
            break;
        }
        case UVK_CMD_SET_DEPTH_BOUNDS: {
            float mn = uvk_rd_f32(&cr), mx = uvk_rd_f32(&cr);
            if (!cr.err && d->fn.vkCmdSetDepthBounds) d->fn.vkCmdSetDepthBounds(cb, mn, mx);
            break;
        }
        case UVK_CMD_SET_STENCIL_CMP_MASK: {
            uint32_t fm = uvk_rd_u32(&cr), m = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdSetStencilCompareMask) d->fn.vkCmdSetStencilCompareMask(cb, fm, m);
            break;
        }
        case UVK_CMD_SET_STENCIL_WR_MASK: {
            uint32_t fm = uvk_rd_u32(&cr), m = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdSetStencilWriteMask) d->fn.vkCmdSetStencilWriteMask(cb, fm, m);
            break;
        }
        case UVK_CMD_SET_STENCIL_REF: {
            uint32_t fm = uvk_rd_u32(&cr), r = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdSetStencilReference) d->fn.vkCmdSetStencilReference(cb, fm, r);
            break;
        }
        case UVK_CMD_BIND_DESC_SETS: {
            uint32_t bp = uvk_rd_u32(&cr), pl_id = uvk_rd_u32(&cr), first = uvk_rd_u32(&cr);
            uint32_t set_cnt = uvk_rd_u32(&cr), dyn_cnt = uvk_rd_u32(&cr);
            if (!cr.err && set_cnt <= 64 && dyn_cnt <= 256) {
                VkDescriptorSet sets[64];
                for (uint32_t i = 0; i < set_cnt; i++)
                    sets[i] = (VkDescriptorSet)tab_get(&d->desc_sets, uvk_rd_u32(&cr));
                const uint32_t *dyns = dyn_cnt ? (const uint32_t *)uvk_rd_ptr(&cr, (size_t)dyn_cnt * 4U) : NULL;
                if (!cr.err && d->fn.vkCmdBindDescriptorSets) {
                    VkPipelineLayout pl = (VkPipelineLayout)tab_get(&d->pipe_layouts, pl_id);
                    d->fn.vkCmdBindDescriptorSets(cb, (VkPipelineBindPoint)bp,
                        pl, first, set_cnt, sets, dyn_cnt, dyns);
                    if (bp == VK_PIPELINE_BIND_POINT_COMPUTE && set_cnt <= 8 && dyn_cnt <= 16) {
                        last_comp_pl = pl;
                        last_comp_first = first;
                        last_comp_scnt = set_cnt;
                        last_comp_dcnt = dyn_cnt;
                        memcpy(last_comp_sets, sets, (size_t)set_cnt * sizeof(VkDescriptorSet));
                        if (dyn_cnt && dyns) memcpy(last_comp_dyns, dyns, (size_t)dyn_cnt * 4U);
                    }
                }
            }
            break;
        }
        case UVK_CMD_BIND_INDEX_BUFFER: {
            uint32_t bid = uvk_rd_u32(&cr), itype = uvk_rd_u32(&cr);
            uint64_t off = uvk_rd_u64(&cr);
            if (!cr.err && d->fn.vkCmdBindIndexBuffer)
                d->fn.vkCmdBindIndexBuffer(cb, (VkBuffer)tab_get(&d->buffers, bid), off, (VkIndexType)itype);
            break;
        }
        case UVK_CMD_BIND_VERTEX_BUFFERS: {
            uint32_t first = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            if (!cr.err && cnt > 0 && cnt <= 32) {
                VkBuffer bufs[32];
                VkDeviceSize offs[32];
                for (uint32_t i = 0; i < cnt; i++) bufs[i] = (VkBuffer)tab_get(&d->buffers, uvk_rd_u32(&cr));
                for (uint32_t i = 0; i < cnt; i++) offs[i] = uvk_rd_u64(&cr);
                if (!cr.err && !g_vk.has_native_rob2) {
                    for (uint32_t i = 0; i < cnt; i++) {
                        if (bufs[i] == VK_NULL_HANDLE) {
                            ensure_null_desc_resources_locked(d);
                            if (d->null_buf) { bufs[i] = d->null_buf; offs[i] = 0; }
                        }
                    }
                }
                if (!cr.err && d->fn.vkCmdBindVertexBuffers)
                    d->fn.vkCmdBindVertexBuffers(cb, first, cnt, bufs, offs);
            }
            break;
        }
        case UVK_CMD_DRAW: {
            uint32_t vc = uvk_rd_u32(&cr), ic = uvk_rd_u32(&cr), fv = uvk_rd_u32(&cr), fi = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdDraw) {
                d->fn.vkCmdDraw(cb, vc, ic, fv, fi);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_DRAW_INDEXED: {
            uint32_t idx = uvk_rd_u32(&cr), inst = uvk_rd_u32(&cr), fidx = uvk_rd_u32(&cr);
            int32_t voff = uvk_rd_i32(&cr);
            uint32_t fi = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdDrawIndexed) {
                d->fn.vkCmdDrawIndexed(cb, idx, inst, fidx, voff, fi);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_DRAW_INDIRECT: {
            uint32_t bid = uvk_rd_u32(&cr), dc = uvk_rd_u32(&cr), st = uvk_rd_u32(&cr);
            uint64_t off = uvk_rd_u64(&cr);
            if (!cr.err && d->fn.vkCmdDrawIndirect) {
                d->fn.vkCmdDrawIndirect(cb, (VkBuffer)tab_get(&d->buffers, bid), off, dc, st);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_DRAW_INDEXED_INDIRECT: {
            uint32_t bid = uvk_rd_u32(&cr), dc = uvk_rd_u32(&cr), st = uvk_rd_u32(&cr);
            uint64_t off = uvk_rd_u64(&cr);
            if (!cr.err && d->fn.vkCmdDrawIndexedIndirect) {
                d->fn.vkCmdDrawIndexedIndirect(cb, (VkBuffer)tab_get(&d->buffers, bid), off, dc, st);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_DISPATCH: {
            uint32_t x = uvk_rd_u32(&cr), y = uvk_rd_u32(&cr), z = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdDispatch) {
                d->fn.vkCmdDispatch(cb, x, y, z);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_DISPATCH_INDIRECT: {
            uint32_t bid = uvk_rd_u32(&cr);
            uint64_t off = uvk_rd_u64(&cr);
            if (!cr.err && d->fn.vkCmdDispatchIndirect) {
                d->fn.vkCmdDispatchIndirect(cb, (VkBuffer)tab_get(&d->buffers, bid), off);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_COPY_BUFFER: {
            uint32_t s = uvk_rd_u32(&cr), dst = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            const VkBufferCopy *regs = (const VkBufferCopy *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkBufferCopy));
            if (!cr.err && regs && d->fn.vkCmdCopyBuffer) {
                d->fn.vkCmdCopyBuffer(cb, (VkBuffer)tab_get(&d->buffers, s),
                                      (VkBuffer)tab_get(&d->buffers, dst), cnt, regs);
                for (uint32_t ri = 0; ri < cnt; ri++)
                    cb_add_buf_write_locked(d, cb_id, dst, regs[ri].dstOffset, regs[ri].size);
            }
            break;
        }
        case UVK_CMD_COPY_IMAGE: {
            uint32_t s = uvk_rd_u32(&cr), sl = uvk_rd_u32(&cr), dst = uvk_rd_u32(&cr), dl = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            const VkImageCopy *regs = (const VkImageCopy *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkImageCopy));
            if (!cr.err && regs && cnt > 0 && d->fn.vkCmdCopyImage) {
                if (d->bcn && (uvk_bcn_is_tracked_image(d->bcn, s) || uvk_bcn_is_tracked_image(d->bcn, dst))) {
                    VkImageCopy *cregs = (VkImageCopy *)malloc((size_t)cnt * sizeof(VkImageCopy));
                    if (cregs) {
                        uvk_bcn_clamp_image_copy(d->bcn, s, dst, cnt, regs, cregs);
                        d->fn.vkCmdCopyImage(cb, (VkImage)tab_get(&d->images, s), vk_xlat_layout((VkImageLayout)sl),
                                             (VkImage)tab_get(&d->images, dst), vk_xlat_layout((VkImageLayout)dl), cnt, cregs);
                        free(cregs);
                    }
                } else {
                    d->fn.vkCmdCopyImage(cb, (VkImage)tab_get(&d->images, s), vk_xlat_layout((VkImageLayout)sl),
                                         (VkImage)tab_get(&d->images, dst), vk_xlat_layout((VkImageLayout)dl), cnt, regs);
                }
                cb_mark_flags_locked(d, cb_id, 0, 1);
            }
            break;
        }
        case UVK_CMD_BLIT_IMAGE: {
            uint32_t s = uvk_rd_u32(&cr), sl = uvk_rd_u32(&cr), dst = uvk_rd_u32(&cr), dl = uvk_rd_u32(&cr);
            uint32_t cnt = uvk_rd_u32(&cr), flt = uvk_rd_u32(&cr);
            const VkImageBlit *regs = (const VkImageBlit *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkImageBlit));
            if (!cr.err && regs && d->fn.vkCmdBlitImage) {
                d->fn.vkCmdBlitImage(cb, (VkImage)tab_get(&d->images, s), vk_xlat_layout((VkImageLayout)sl),
                                     (VkImage)tab_get(&d->images, dst), vk_xlat_layout((VkImageLayout)dl),
                                     cnt, regs, (VkFilter)flt);
                cb_mark_flags_locked(d, cb_id, 0, 1);
            }
            break;
        }
        case UVK_CMD_COPY_BUFFER_TO_IMAGE: {
            uint32_t sb = uvk_rd_u32(&cr), di = uvk_rd_u32(&cr), dl = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            const VkBufferImageCopy *regs = (const VkBufferImageCopy *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkBufferImageCopy));
            if (!cr.err && regs && cnt > 0) {
                VkBuffer sbuf = (VkBuffer)tab_get(&d->buffers, sb);
                VkImageLayout xlay = vk_xlat_layout((VkImageLayout)dl);
                if (d->bcn && uvk_bcn_record_copy_buf_to_img(d->bcn, cb, cb_id, cmd_pool_id,
                                                             sbuf, di, xlay, cnt, regs)) {
                    /* Restore caller's compute bindings if any were active before the transfer */
                    if (last_comp_pipe && d->fn.vkCmdBindPipeline)
                        d->fn.vkCmdBindPipeline(cb, VK_PIPELINE_BIND_POINT_COMPUTE, last_comp_pipe);
                    if (last_comp_pl && last_comp_scnt > 0 && d->fn.vkCmdBindDescriptorSets)
                        d->fn.vkCmdBindDescriptorSets(cb, VK_PIPELINE_BIND_POINT_COMPUTE, last_comp_pl,
                            last_comp_first, last_comp_scnt, last_comp_sets,
                            last_comp_dcnt, last_comp_dcnt ? last_comp_dyns : NULL);
                } else if (d->fn.vkCmdCopyBufferToImage) {
                    d->fn.vkCmdCopyBufferToImage(cb, sbuf, (VkImage)tab_get(&d->images, di), xlay, cnt, regs);
                }
                cb_mark_flags_locked(d, cb_id, 0, 1);
            }
            break;
        }
        case UVK_CMD_COPY_IMAGE_TO_BUFFER: {
            uint32_t si = uvk_rd_u32(&cr), sl = uvk_rd_u32(&cr), db = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            const VkBufferImageCopy *regs = (const VkBufferImageCopy *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkBufferImageCopy));
            if (!cr.err && regs && d->fn.vkCmdCopyImageToBuffer) {
                d->fn.vkCmdCopyImageToBuffer(cb, (VkImage)tab_get(&d->images, si), vk_xlat_layout((VkImageLayout)sl),
                                             (VkBuffer)tab_get(&d->buffers, db), cnt, regs);
                const uvk_img_meta_t *im = get_img_meta_locked(d, si);
                uint64_t bpp = im ? uvk_fmt_max_bpp(im->format) : 16ULL;
                for (uint32_t ri = 0; ri < cnt; ri++) {
                    uint64_t rpx = regs[ri].bufferRowLength ? regs[ri].bufferRowLength : regs[ri].imageExtent.width;
                    uint64_t irows = regs[ri].bufferImageHeight ? regs[ri].bufferImageHeight : regs[ri].imageExtent.height;
                    uint64_t dep = regs[ri].imageExtent.depth ? regs[ri].imageExtent.depth : 1ULL;
                    uint64_t lays = regs[ri].imageSubresource.layerCount ? regs[ri].imageSubresource.layerCount : 1ULL;
                    uint64_t span = rpx * irows * dep * lays * bpp;
                    cb_add_buf_write_locked(d, cb_id, db, regs[ri].bufferOffset, span ? span : VK_WHOLE_SIZE);
                }
            }
            break;
        }
        case UVK_CMD_UPDATE_BUFFER: {
            uint32_t bid = uvk_rd_u32(&cr);
            uint64_t off = uvk_rd_u64(&cr), sz = uvk_rd_u64(&cr);
            const void *data = uvk_rd_ptr(&cr, (size_t)sz);
            if (!cr.err && data && d->fn.vkCmdUpdateBuffer) {
                d->fn.vkCmdUpdateBuffer(cb, (VkBuffer)tab_get(&d->buffers, bid), off, sz, data);
                cb_add_buf_write_locked(d, cb_id, bid, off, sz);
            }
            break;
        }
        case UVK_CMD_FILL_BUFFER: {
            uint32_t bid = uvk_rd_u32(&cr), val = uvk_rd_u32(&cr);
            uint64_t off = uvk_rd_u64(&cr), sz = uvk_rd_u64(&cr);
            if (!cr.err && d->fn.vkCmdFillBuffer) {
                d->fn.vkCmdFillBuffer(cb, (VkBuffer)tab_get(&d->buffers, bid), off, sz, val);
                cb_add_buf_write_locked(d, cb_id, bid, off, sz);
            }
            break;
        }
        case UVK_CMD_CLEAR_COLOR_IMAGE: {
            uint32_t iid = uvk_rd_u32(&cr), lay = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            VkClearColorValue cv;
            uvk_rd_bytes(&cr, &cv, sizeof(cv));
            const VkImageSubresourceRange *rng = (const VkImageSubresourceRange *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkImageSubresourceRange));
            if (!cr.err && rng && d->fn.vkCmdClearColorImage) {
                d->fn.vkCmdClearColorImage(cb, (VkImage)tab_get(&d->images, iid), vk_xlat_layout((VkImageLayout)lay), &cv, cnt, rng);
                cb_mark_flags_locked(d, cb_id, 0, 1);
            }
            break;
        }
        case UVK_CMD_CLEAR_DEPTH_STENCIL: {
            uint32_t iid = uvk_rd_u32(&cr), lay = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            VkClearDepthStencilValue dv;
            uvk_rd_bytes(&cr, &dv, sizeof(dv));
            const VkImageSubresourceRange *rng = (const VkImageSubresourceRange *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkImageSubresourceRange));
            if (!cr.err && rng && d->fn.vkCmdClearDepthStencilImage) {
                d->fn.vkCmdClearDepthStencilImage(cb, (VkImage)tab_get(&d->images, iid), vk_xlat_layout((VkImageLayout)lay), &dv, cnt, rng);
                cb_mark_flags_locked(d, cb_id, 0, 1);
            }
            break;
        }
        case UVK_CMD_CLEAR_ATTACHMENTS: {
            uint32_t ac = uvk_rd_u32(&cr), rc = uvk_rd_u32(&cr);
            const VkClearAttachment *as = (const VkClearAttachment *)uvk_rd_ptr(&cr, (size_t)ac * sizeof(VkClearAttachment));
            const VkClearRect *rs = (const VkClearRect *)uvk_rd_ptr(&cr, (size_t)rc * sizeof(VkClearRect));
            if (!cr.err && as && rs && d->fn.vkCmdClearAttachments)
                d->fn.vkCmdClearAttachments(cb, ac, as, rc, rs);
            break;
        }
        case UVK_CMD_RESOLVE_IMAGE: {
            uint32_t s = uvk_rd_u32(&cr), sl = uvk_rd_u32(&cr), dst = uvk_rd_u32(&cr), dl = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr);
            const VkImageResolve *regs = (const VkImageResolve *)uvk_rd_ptr(&cr, (size_t)cnt * sizeof(VkImageResolve));
            if (!cr.err && regs && d->fn.vkCmdResolveImage) {
                d->fn.vkCmdResolveImage(cb, (VkImage)tab_get(&d->images, s), vk_xlat_layout((VkImageLayout)sl),
                                        (VkImage)tab_get(&d->images, dst), vk_xlat_layout((VkImageLayout)dl), cnt, regs);
                cb_mark_flags_locked(d, cb_id, 0, 1);
            }
            break;
        }
        case UVK_CMD_SET_EVENT: {
            uint32_t eid = uvk_rd_u32(&cr), sm = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdSetEvent) d->fn.vkCmdSetEvent(cb, (VkEvent)tab_get(&d->events, eid), sm);
            break;
        }
        case UVK_CMD_RESET_EVENT: {
            uint32_t eid = uvk_rd_u32(&cr), sm = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdResetEvent) d->fn.vkCmdResetEvent(cb, (VkEvent)tab_get(&d->events, eid), sm);
            break;
        }
        case UVK_CMD_WAIT_EVENTS:
        case UVK_CMD_PIPELINE_BARRIER: {
            uint32_t ev_cnt = (hdr.op == UVK_CMD_WAIT_EVENTS) ? uvk_rd_u32(&cr) : 0;
            VkEvent *evs = NULL;
            if (ev_cnt > 0 && ev_cnt <= 256) {
                evs = (VkEvent *)malloc((size_t)ev_cnt * sizeof(VkEvent));
                for (uint32_t i = 0; i < ev_cnt && evs; i++) evs[i] = (VkEvent)tab_get(&d->events, uvk_rd_u32(&cr));
            }
            uint32_t src_sm = uvk_rd_u32(&cr), dst_sm = uvk_rd_u32(&cr);
            uint32_t dep_fl = (hdr.op == UVK_CMD_PIPELINE_BARRIER) ? uvk_rd_u32(&cr) : 0;
            uint32_t mc = uvk_rd_u32(&cr), bc = uvk_rd_u32(&cr), ic = uvk_rd_u32(&cr);
            VkMemoryBarrier *mbs = mc ? (VkMemoryBarrier *)calloc(mc, sizeof(*mbs)) : NULL;
            VkBufferMemoryBarrier *bbs = bc ? (VkBufferMemoryBarrier *)calloc(bc, sizeof(*bbs)) : NULL;
            VkImageMemoryBarrier *ibs = ic ? (VkImageMemoryBarrier *)calloc(ic, sizeof(*ibs)) : NULL;
            for (uint32_t i = 0; i < mc && mbs; i++) {
                mbs[i].sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
                mbs[i].srcAccessMask = uvk_rd_u32(&cr);
                mbs[i].dstAccessMask = uvk_rd_u32(&cr);
            }
            for (uint32_t i = 0; i < bc && bbs; i++) {
                bbs[i].sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER;
                bbs[i].srcAccessMask = uvk_rd_u32(&cr);
                bbs[i].dstAccessMask = uvk_rd_u32(&cr);
                bbs[i].srcQueueFamilyIndex = uvk_rd_u32(&cr);
                bbs[i].dstQueueFamilyIndex = uvk_rd_u32(&cr);
                bbs[i].buffer = (VkBuffer)tab_get(&d->buffers, uvk_rd_u32(&cr));
                bbs[i].offset = uvk_rd_u64(&cr);
                bbs[i].size = uvk_rd_u64(&cr);
            }
            for (uint32_t i = 0; i < ic && ibs; i++) {
                ibs[i].sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
                ibs[i].srcAccessMask = uvk_rd_u32(&cr);
                ibs[i].dstAccessMask = uvk_rd_u32(&cr);
                ibs[i].oldLayout = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&cr));
                ibs[i].newLayout = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&cr));
                ibs[i].srcQueueFamilyIndex = uvk_rd_u32(&cr);
                ibs[i].dstQueueFamilyIndex = uvk_rd_u32(&cr);
                ibs[i].image = (VkImage)tab_get(&d->images, uvk_rd_u32(&cr));
                uvk_rd_bytes(&cr, &ibs[i].subresourceRange, sizeof(VkImageSubresourceRange));
            }
            if (!cr.err) {
                if (hdr.op == UVK_CMD_PIPELINE_BARRIER && d->fn.vkCmdPipelineBarrier) {
                    d->fn.vkCmdPipelineBarrier(cb, src_sm, dst_sm, dep_fl, mc, mbs, bc, bbs, ic, ibs);
                } else if (hdr.op == UVK_CMD_WAIT_EVENTS && d->fn.vkCmdWaitEvents) {
                    d->fn.vkCmdWaitEvents(cb, ev_cnt, evs, src_sm, dst_sm, mc, mbs, bc, bbs, ic, ibs);
                }
            }
            free(evs); free(mbs); free(bbs); free(ibs);
            break;
        }
        case UVK_CMD_BEGIN_QUERY: {
            uint32_t qp = uvk_rd_u32(&cr), q = uvk_rd_u32(&cr), fl = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdBeginQuery) d->fn.vkCmdBeginQuery(cb, (VkQueryPool)tab_get(&d->query_pools, qp), q, fl);
            break;
        }
        case UVK_CMD_END_QUERY: {
            uint32_t qp = uvk_rd_u32(&cr), q = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdEndQuery) d->fn.vkCmdEndQuery(cb, (VkQueryPool)tab_get(&d->query_pools, qp), q);
            break;
        }
        case UVK_CMD_RESET_QUERY_POOL: {
            uint32_t qp = uvk_rd_u32(&cr), fq = uvk_rd_u32(&cr), qc = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdResetQueryPool) d->fn.vkCmdResetQueryPool(cb, (VkQueryPool)tab_get(&d->query_pools, qp), fq, qc);
            break;
        }
        case UVK_CMD_WRITE_TIMESTAMP: {
            uint32_t st = uvk_rd_u32(&cr), qp = uvk_rd_u32(&cr), q = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdWriteTimestamp) d->fn.vkCmdWriteTimestamp(cb, (VkPipelineStageFlagBits)st, (VkQueryPool)tab_get(&d->query_pools, qp), q);
            break;
        }
        case UVK_CMD_COPY_QUERY_RESULTS: {
            uint32_t qp = uvk_rd_u32(&cr), fq = uvk_rd_u32(&cr), qc = uvk_rd_u32(&cr), bid = uvk_rd_u32(&cr), fl = uvk_rd_u32(&cr);
            uint64_t off = uvk_rd_u64(&cr), st = uvk_rd_u64(&cr);
            if (!cr.err && d->fn.vkCmdCopyQueryPoolResults) {
                d->fn.vkCmdCopyQueryPoolResults(cb, (VkQueryPool)tab_get(&d->query_pools, qp), fq, qc,
                                                (VkBuffer)tab_get(&d->buffers, bid), off, st, fl);
                cb_add_buf_write_locked(d, cb_id, bid, off, VK_WHOLE_SIZE);
            }
            break;
        }
        case UVK_CMD_PUSH_CONSTANTS: {
            uint32_t pl = uvk_rd_u32(&cr), sf = uvk_rd_u32(&cr), off = uvk_rd_u32(&cr), sz = uvk_rd_u32(&cr);
            const void *data = uvk_rd_ptr(&cr, sz);
            if (!cr.err && data && d->fn.vkCmdPushConstants)
                d->fn.vkCmdPushConstants(cb, (VkPipelineLayout)tab_get(&d->pipe_layouts, pl), sf, off, sz, data);
            break;
        }
        case UVK_CMD_BEGIN_RENDER_PASS: {
            VkRenderPassBeginInfo bi = {0};
            bi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
            bi.renderPass = (VkRenderPass)tab_get(&d->render_passes, uvk_rd_u32(&cr));
            bi.framebuffer = (VkFramebuffer)tab_get(&d->framebuffers, uvk_rd_u32(&cr));
            uvk_rd_bytes(&cr, &bi.renderArea, sizeof(VkRect2D));
            uint32_t cc = uvk_rd_u32(&cr);
            uint32_t sc = uvk_rd_u32(&cr);
            const VkClearValue *cvs = cc ? (const VkClearValue *)uvk_rd_ptr(&cr, (size_t)cc * sizeof(VkClearValue)) : NULL;
            bi.clearValueCount = cc;
            bi.pClearValues = cvs;
            VkRenderPassAttachmentBeginInfo abi = {0};
            VkImageView att_ivs[64];
            if (!cr.err && cr.pos + 4 <= cr.len) {
                uint32_t ac = uvk_rd_u32(&cr);
                if (ac > 0 && ac <= 64) {
                    for (uint32_t i = 0; i < ac; i++) att_ivs[i] = (VkImageView)tab_get(&d->img_views, uvk_rd_u32(&cr));
                    abi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_ATTACHMENT_BEGIN_INFO;
                    abi.attachmentCount = ac;
                    abi.pAttachments = att_ivs;
                    bi.pNext = &abi;
                }
            }
            if (!cr.err && d->fn.vkCmdBeginRenderPass) {
                d->fn.vkCmdBeginRenderPass(cb, &bi, (VkSubpassContents)sc);
                cb_mark_flags_locked(d, cb_id, 0, 1);
            }
            break;
        }
        case UVK_CMD_NEXT_SUBPASS: {
            uint32_t sc = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdNextSubpass) d->fn.vkCmdNextSubpass(cb, (VkSubpassContents)sc);
            break;
        }
        case UVK_CMD_END_RENDER_PASS: {
            if (d->fn.vkCmdEndRenderPass) d->fn.vkCmdEndRenderPass(cb);
            break;
        }
        case UVK_CMD_EXECUTE_COMMANDS: {
            uint32_t cnt = uvk_rd_u32(&cr);
            if (!cr.err && cnt > 0 && cnt <= 256) {
                VkCommandBuffer cbs[256];
                uint32_t cids[256];
                for (uint32_t i = 0; i < cnt; i++) {
                    cids[i] = uvk_rd_u32(&cr);
                    cbs[i] = (VkCommandBuffer)tab_get(&d->cmd_bufs, cids[i]);
                }
                if (!cr.err && d->fn.vkCmdExecuteCommands) {
                    d->fn.vkCmdExecuteCommands(cb, cnt, cbs);
                    for (uint32_t i = 0; i < cnt; i++) cb_merge_secondary_locked(d, cb_id, cids[i]);
                }
            }
            break;
        }
        case UVK_CMD_SET_DEVICE_MASK: {
            uint32_t m = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdSetDeviceMask) d->fn.vkCmdSetDeviceMask(cb, m);
            break;
        }
        case UVK_CMD_DISPATCH_BASE: {
            uint32_t bx = uvk_rd_u32(&cr), by = uvk_rd_u32(&cr), bz = uvk_rd_u32(&cr);
            uint32_t gx = uvk_rd_u32(&cr), gy = uvk_rd_u32(&cr), gz = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdDispatchBase) {
                d->fn.vkCmdDispatchBase(cb, bx, by, bz, gx, gy, gz);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_BEGIN_RENDER_PASS2: {
            VkRenderPassBeginInfo bi = {0};
            bi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
            bi.renderPass = (VkRenderPass)tab_get(&d->render_passes, uvk_rd_u32(&cr));
            bi.framebuffer = (VkFramebuffer)tab_get(&d->framebuffers, uvk_rd_u32(&cr));
            uvk_rd_bytes(&cr, &bi.renderArea, sizeof(VkRect2D));
            uint32_t cc = uvk_rd_u32(&cr);
            uint32_t sc = uvk_rd_u32(&cr);
            const VkClearValue *cvs = cc ? (const VkClearValue *)uvk_rd_ptr(&cr, (size_t)cc * sizeof(VkClearValue)) : NULL;
            bi.clearValueCount = cc;
            bi.pClearValues = cvs;
            VkRenderPassAttachmentBeginInfo abi = {0};
            VkImageView att_ivs[64];
            if (!cr.err && cr.pos + 4 <= cr.len) {
                uint32_t ac = uvk_rd_u32(&cr);
                if (ac > 0 && ac <= 64) {
                    for (uint32_t i = 0; i < ac; i++) att_ivs[i] = (VkImageView)tab_get(&d->img_views, uvk_rd_u32(&cr));
                    abi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_ATTACHMENT_BEGIN_INFO;
                    abi.attachmentCount = ac;
                    abi.pAttachments = att_ivs;
                    bi.pNext = &abi;
                }
            }
            VkSubpassBeginInfo sbi = { VK_STRUCTURE_TYPE_SUBPASS_BEGIN_INFO, NULL, (VkSubpassContents)sc };
            if (!cr.err) {
                if (d->fn.vkCmdBeginRenderPass2) d->fn.vkCmdBeginRenderPass2(cb, &bi, &sbi);
                else if (d->fn.vkCmdBeginRenderPass) d->fn.vkCmdBeginRenderPass(cb, &bi, (VkSubpassContents)sc);
                cb_mark_flags_locked(d, cb_id, 0, 1);
            }
            break;
        }
        case UVK_CMD_NEXT_SUBPASS2: {
            uint32_t sc = uvk_rd_u32(&cr);
            VkSubpassBeginInfo sbi = { VK_STRUCTURE_TYPE_SUBPASS_BEGIN_INFO, NULL, (VkSubpassContents)sc };
            VkSubpassEndInfo sei = { VK_STRUCTURE_TYPE_SUBPASS_END_INFO, NULL };
            if (!cr.err) {
                if (d->fn.vkCmdNextSubpass2) d->fn.vkCmdNextSubpass2(cb, &sbi, &sei);
                else if (d->fn.vkCmdNextSubpass) d->fn.vkCmdNextSubpass(cb, (VkSubpassContents)sc);
            }
            break;
        }
        case UVK_CMD_END_RENDER_PASS2: {
            VkSubpassEndInfo sei = { VK_STRUCTURE_TYPE_SUBPASS_END_INFO, NULL };
            if (d->fn.vkCmdEndRenderPass2) d->fn.vkCmdEndRenderPass2(cb, &sei);
            else if (d->fn.vkCmdEndRenderPass) d->fn.vkCmdEndRenderPass(cb);
            break;
        }
        case UVK_CMD_SET_LINE_STIPPLE: {
            uint32_t factor = uvk_rd_u32(&cr);
            uint32_t pattern = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdSetLineStipple)
                d->fn.vkCmdSetLineStipple(cb, factor, (uint16_t)pattern);
            break;
        }
        case UVK_CMD_BIND_TF_BUFFERS: {
            uint32_t first = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr), has_sz = uvk_rd_u32(&cr);
            if (!cr.err && cnt > 0 && cnt <= 32) {
                VkBuffer bufs[32]; VkDeviceSize offs[32], szs[32]; uint32_t bids[32];
                for (uint32_t i = 0; i < cnt; i++) { bids[i] = uvk_rd_u32(&cr); bufs[i] = (VkBuffer)tab_get(&d->buffers, bids[i]); }
                for (uint32_t i = 0; i < cnt; i++) offs[i] = uvk_rd_u64(&cr);
                if (has_sz) { for (uint32_t i = 0; i < cnt; i++) szs[i] = uvk_rd_u64(&cr); }
                if (!cr.err && d->fn.vkCmdBindTransformFeedbackBuffersEXT) {
                    d->fn.vkCmdBindTransformFeedbackBuffersEXT(cb, first, cnt, bufs, offs, has_sz ? szs : NULL);
                    for (uint32_t i = 0; i < cnt; i++)
                        cb_add_buf_write_locked(d, cb_id, bids[i], offs[i], has_sz ? szs[i] : VK_WHOLE_SIZE);
                }
            }
            break;
        }
        case UVK_CMD_BEGIN_TF: {
            uint32_t first = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr), has_cb = uvk_rd_u32(&cr), has_off = uvk_rd_u32(&cr);
            if (!cr.err && cnt <= 32) {
                VkBuffer bufs[32]; VkDeviceSize offs[32]; uint32_t bids[32];
                if (has_cb) { for (uint32_t i = 0; i < cnt; i++) { bids[i] = uvk_rd_u32(&cr); bufs[i] = (VkBuffer)tab_get(&d->buffers, bids[i]); } }
                if (has_off) { for (uint32_t i = 0; i < cnt; i++) offs[i] = uvk_rd_u64(&cr); }
                if (!cr.err && d->fn.vkCmdBeginTransformFeedbackEXT) {
                    d->fn.vkCmdBeginTransformFeedbackEXT(cb, first, cnt, has_cb ? bufs : NULL, has_off ? offs : NULL);
                    if (has_cb) {
                        for (uint32_t i = 0; i < cnt; i++)
                            cb_add_buf_write_locked(d, cb_id, bids[i], has_off ? offs[i] : 0ULL, VK_WHOLE_SIZE);
                    }
                }
            }
            break;
        }
        case UVK_CMD_END_TF: {
            uint32_t first = uvk_rd_u32(&cr), cnt = uvk_rd_u32(&cr), has_cb = uvk_rd_u32(&cr), has_off = uvk_rd_u32(&cr);
            if (!cr.err && cnt <= 32) {
                VkBuffer bufs[32]; VkDeviceSize offs[32]; uint32_t bids[32];
                if (has_cb) { for (uint32_t i = 0; i < cnt; i++) { bids[i] = uvk_rd_u32(&cr); bufs[i] = (VkBuffer)tab_get(&d->buffers, bids[i]); } }
                if (has_off) { for (uint32_t i = 0; i < cnt; i++) offs[i] = uvk_rd_u64(&cr); }
                if (!cr.err && d->fn.vkCmdEndTransformFeedbackEXT) {
                    d->fn.vkCmdEndTransformFeedbackEXT(cb, first, cnt, has_cb ? bufs : NULL, has_off ? offs : NULL);
                    if (has_cb) {
                        for (uint32_t i = 0; i < cnt; i++)
                            cb_add_buf_write_locked(d, cb_id, bids[i], has_off ? offs[i] : 0ULL, VK_WHOLE_SIZE);
                    }
                }
            }
            break;
        }
        case UVK_CMD_BEGIN_QUERY_INDEXED: {
            uint32_t qp = uvk_rd_u32(&cr), q = uvk_rd_u32(&cr), fl = uvk_rd_u32(&cr), idx = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdBeginQueryIndexedEXT)
                d->fn.vkCmdBeginQueryIndexedEXT(cb, (VkQueryPool)tab_get(&d->query_pools, qp), q, fl, idx);
            break;
        }
        case UVK_CMD_END_QUERY_INDEXED: {
            uint32_t qp = uvk_rd_u32(&cr), q = uvk_rd_u32(&cr), idx = uvk_rd_u32(&cr);
            if (!cr.err && d->fn.vkCmdEndQueryIndexedEXT)
                d->fn.vkCmdEndQueryIndexedEXT(cb, (VkQueryPool)tab_get(&d->query_pools, qp), q, idx);
            break;
        }
        case UVK_CMD_DRAW_INDIRECT_BYTE_COUNT: {
            uint32_t ic = uvk_rd_u32(&cr), fi = uvk_rd_u32(&cr), bid = uvk_rd_u32(&cr), co = uvk_rd_u32(&cr), vs = uvk_rd_u32(&cr);
            uint64_t off = uvk_rd_u64(&cr);
            if (!cr.err && d->fn.vkCmdDrawIndirectByteCountEXT) {
                d->fn.vkCmdDrawIndirectByteCountEXT(cb, ic, fi, (VkBuffer)tab_get(&d->buffers, bid), off, co, vs);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_DRAW_INDIRECT_COUNT: {
            uint32_t bid = uvk_rd_u32(&cr), cbid = uvk_rd_u32(&cr), mdc = uvk_rd_u32(&cr), st = uvk_rd_u32(&cr);
            uint64_t boff = uvk_rd_u64(&cr), coff = uvk_rd_u64(&cr);
            if (!cr.err && d->fn.vkCmdDrawIndirectCount) {
                d->fn.vkCmdDrawIndirectCount(cb, (VkBuffer)tab_get(&d->buffers, bid), boff,
                                             (VkBuffer)tab_get(&d->buffers, cbid), coff, mdc, st);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_DRAW_INDEXED_INDIRECT_COUNT: {
            uint32_t bid = uvk_rd_u32(&cr), cbid = uvk_rd_u32(&cr), mdc = uvk_rd_u32(&cr), st = uvk_rd_u32(&cr);
            uint64_t boff = uvk_rd_u64(&cr), coff = uvk_rd_u64(&cr);
            if (!cr.err && d->fn.vkCmdDrawIndexedIndirectCount) {
                d->fn.vkCmdDrawIndexedIndirectCount(cb, (VkBuffer)tab_get(&d->buffers, bid), boff,
                                                    (VkBuffer)tab_get(&d->buffers, cbid), coff, mdc, st);
                cb_mark_flags_locked(d, cb_id, 1, 0);
            }
            break;
        }
        case UVK_CMD_BEGIN_RENDERING: {
            cb_mark_flags_locked(d, cb_id, 0, 1);
            uint32_t rflags = uvk_rd_u32(&cr);
            VkRect2D rarea;
            uvk_rd_bytes(&cr, &rarea, sizeof(rarea));
            uint32_t lcnt = uvk_rd_u32(&cr), vmask = uvk_rd_u32(&cr);
            uint32_t ccnt = uvk_rd_u32(&cr), has_d = uvk_rd_u32(&cr), has_s = uvk_rd_u32(&cr);
            if (cr.err || ccnt > 8) break;

            uvk_dynr_att_wire_t col_w[8], d_w, s_w;
            memset(&d_w, 0, sizeof(d_w));
            memset(&s_w, 0, sizeof(s_w));
            for (uint32_t i = 0; i < ccnt; i++) uvk_rd_bytes(&cr, &col_w[i], sizeof(col_w[i]));
            if (has_d) uvk_rd_bytes(&cr, &d_w, sizeof(d_w));
            if (has_s) uvk_rd_bytes(&cr, &s_w, sizeof(s_w));
            if (cr.err) break;

            if (d->has_native_dynr && d->fn.vkCmdBeginRendering) {
                VkRenderingAttachmentInfo cols[8], da, sa;
                memset(cols, 0, sizeof(cols)); memset(&da, 0, sizeof(da)); memset(&sa, 0, sizeof(sa));
                for (uint32_t i = 0; i < ccnt; i++) {
                    cols[i].sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO;
                    cols[i].imageView = (VkImageView)tab_get(&d->img_views, col_w[i].iv_id);
                    cols[i].imageLayout = vk_xlat_layout((VkImageLayout)col_w[i].layout);
                    cols[i].resolveMode = (VkResolveModeFlagBits)col_w[i].resolve_mode;
                    cols[i].resolveImageView = (VkImageView)tab_get(&d->img_views, col_w[i].resolve_iv_id);
                    cols[i].resolveImageLayout = vk_xlat_layout((VkImageLayout)col_w[i].resolve_layout);
                    cols[i].loadOp = (VkAttachmentLoadOp)col_w[i].load_op;
                    cols[i].storeOp = (VkAttachmentStoreOp)col_w[i].store_op;
                    cols[i].clearValue = col_w[i].clear_val;
                }
                if (has_d) {
                    da.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO;
                    da.imageView = (VkImageView)tab_get(&d->img_views, d_w.iv_id);
                    da.imageLayout = vk_xlat_layout((VkImageLayout)d_w.layout);
                    da.resolveMode = (VkResolveModeFlagBits)d_w.resolve_mode;
                    da.resolveImageView = (VkImageView)tab_get(&d->img_views, d_w.resolve_iv_id);
                    da.resolveImageLayout = vk_xlat_layout((VkImageLayout)d_w.resolve_layout);
                    da.loadOp = (VkAttachmentLoadOp)d_w.load_op;
                    da.storeOp = (VkAttachmentStoreOp)d_w.store_op;
                    da.clearValue = d_w.clear_val;
                }
                if (has_s) {
                    sa.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO;
                    sa.imageView = (VkImageView)tab_get(&d->img_views, s_w.iv_id);
                    sa.imageLayout = vk_xlat_layout((VkImageLayout)s_w.layout);
                    sa.resolveMode = (VkResolveModeFlagBits)s_w.resolve_mode;
                    sa.resolveImageView = (VkImageView)tab_get(&d->img_views, s_w.resolve_iv_id);
                    sa.resolveImageLayout = vk_xlat_layout((VkImageLayout)s_w.resolve_layout);
                    sa.loadOp = (VkAttachmentLoadOp)s_w.load_op;
                    sa.storeOp = (VkAttachmentStoreOp)s_w.store_op;
                    sa.clearValue = s_w.clear_val;
                }
                VkRenderingInfo ri = {0};
                ri.sType = VK_STRUCTURE_TYPE_RENDERING_INFO;
                ri.flags = rflags;
                ri.renderArea = rarea;
                ri.layerCount = lcnt;
                ri.viewMask = vmask;
                ri.colorAttachmentCount = ccnt;
                ri.pColorAttachments = ccnt ? cols : NULL;
                ri.pDepthAttachment = has_d ? &da : NULL;
                ri.pStencilAttachment = has_s ? &sa : NULL;
                d->fn.vkCmdBeginRendering(cb, &ri);
            } else {
                /* Emulate VK_KHR_dynamic_rendering on Vulkan 1.1/1.2 via cached VkRenderPass + VkFramebuffer */
                uvk_dynr_rp_key_t key;
                memset(&key, 0, sizeof(key));
                key.color_cnt = ccnt;
                key.view_mask = vmask;
                key.samples = VK_SAMPLE_COUNT_1_BIT;
                VkImageView att_ivs[17];
                VkClearValue clears[17];
                uint32_t att_cnt = 0;
                uint32_t fb_w = UINT32_MAX, fb_h = UINT32_MAX;
                int resuming = !!(rflags & VK_RENDERING_RESUMING_BIT);
                int suspending = !!(rflags & VK_RENDERING_SUSPENDING_BIT);

                for (uint32_t i = 0; i < ccnt; i++) {
                    VkImageView iv = (VkImageView)tab_get(&d->img_views, col_w[i].iv_id);
                    const uvk_iv_meta_t *ivm = get_iv_meta_locked(d, col_w[i].iv_id);
                    const uvk_img_meta_t *im = ivm ? get_img_meta_locked(d, ivm->img_id) : NULL;
                    if (!iv || !ivm) {
                        key.color_fmts[i] = VK_FORMAT_UNDEFINED;
                        continue;
                    }
                    key.color_fmts[i] = ivm->format;
                    key.color_load[i] = (uint8_t)(resuming ? VK_ATTACHMENT_LOAD_OP_LOAD : col_w[i].load_op);
                    key.color_store[i] = (uint8_t)(suspending ? VK_ATTACHMENT_STORE_OP_STORE : col_w[i].store_op);
                    key.color_lay[i] = vk_xlat_layout((VkImageLayout)col_w[i].layout);
                    if (im) {
                        if (im->samples > key.samples) key.samples = im->samples;
                        uint32_t mw = im->width >> ivm->base_mip;  if (!mw) mw = 1U;
                        uint32_t mh = im->height >> ivm->base_mip; if (!mh) mh = 1U;
                        if (mw < fb_w) fb_w = mw;
                        if (mh < fb_h) fb_h = mh;
                    }
                    att_ivs[att_cnt] = iv;
                    clears[att_cnt] = col_w[i].clear_val;
                    att_cnt++;
                    VkImageView riv = (col_w[i].resolve_mode != VK_RESOLVE_MODE_NONE && col_w[i].resolve_iv_id)
                                      ? (VkImageView)tab_get(&d->img_views, col_w[i].resolve_iv_id) : VK_NULL_HANDLE;
                    if (riv) {
                        key.color_has_res[i] = 1;
                        key.color_res_lay[i] = vk_xlat_layout((VkImageLayout)col_w[i].resolve_layout);
                        att_ivs[att_cnt] = riv;
                        clears[att_cnt] = col_w[i].clear_val;
                        att_cnt++;
                    }
                }
                uint32_t ds_iv_id = (has_d && d_w.iv_id) ? d_w.iv_id : ((has_s && s_w.iv_id) ? s_w.iv_id : 0U);
                if (ds_iv_id) {
                    VkImageView ds_iv = (VkImageView)tab_get(&d->img_views, ds_iv_id);
                    const uvk_iv_meta_t *ivm = get_iv_meta_locked(d, ds_iv_id);
                    const uvk_img_meta_t *im = ivm ? get_img_meta_locked(d, ivm->img_id) : NULL;
                    if (ds_iv && ivm) {
                        key.ds_fmt = ivm->format;
                        key.d_load  = (uint8_t)(has_d ? (resuming ? VK_ATTACHMENT_LOAD_OP_LOAD : d_w.load_op) : VK_ATTACHMENT_LOAD_OP_DONT_CARE);
                        key.d_store = (uint8_t)(has_d ? (suspending ? VK_ATTACHMENT_STORE_OP_STORE : d_w.store_op) : VK_ATTACHMENT_STORE_OP_DONT_CARE);
                        key.s_load  = (uint8_t)(has_s ? (resuming ? VK_ATTACHMENT_LOAD_OP_LOAD : s_w.load_op) : VK_ATTACHMENT_LOAD_OP_DONT_CARE);
                        key.s_store = (uint8_t)(has_s ? (suspending ? VK_ATTACHMENT_STORE_OP_STORE : s_w.store_op) : VK_ATTACHMENT_STORE_OP_DONT_CARE);
                        key.ds_lay = vk_xlat_layout((VkImageLayout)(has_d ? d_w.layout : s_w.layout));
                        if (im) {
                            if (im->samples > key.samples) key.samples = im->samples;
                            uint32_t mw = im->width >> ivm->base_mip;  if (!mw) mw = 1U;
                            uint32_t mh = im->height >> ivm->base_mip; if (!mh) mh = 1U;
                            if (mw < fb_w) fb_w = mw;
                            if (mh < fb_h) fb_h = mh;
                        }
                        att_ivs[att_cnt] = ds_iv;
                        clears[att_cnt].depthStencil.depth = has_d ? d_w.clear_val.depthStencil.depth : 1.0f;
                        clears[att_cnt].depthStencil.stencil = has_s ? s_w.clear_val.depthStencil.stencil : 0U;
                        att_cnt++;
                    }
                }
                if (fb_w == UINT32_MAX) fb_w = (uint32_t)rarea.offset.x + rarea.extent.width;
                if (fb_h == UINT32_MAX) fb_h = (uint32_t)rarea.offset.y + rarea.extent.height;
                uint32_t fb_layers = lcnt ? lcnt : 1U;
                VkRenderPass rp = dynr_get_rp_locked(d, &key);
                VkFramebuffer fb = rp ? dynr_get_fb_locked(d, rp, fb_w, fb_h, fb_layers, att_cnt, att_ivs) : VK_NULL_HANDLE;
                if (rp && fb && d->fn.vkCmdBeginRenderPass) {
                    VkRenderPassBeginInfo rpbi = {0};
                    rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
                    rpbi.renderPass = rp;
                    rpbi.framebuffer = fb;
                    rpbi.renderArea = rarea;
                    rpbi.clearValueCount = att_cnt;
                    rpbi.pClearValues = att_cnt ? clears : NULL;
                    VkSubpassContents sc = (rflags & VK_RENDERING_CONTENTS_SECONDARY_COMMAND_BUFFERS_BIT)
                                           ? VK_SUBPASS_CONTENTS_SECONDARY_COMMAND_BUFFERS
                                           : VK_SUBPASS_CONTENTS_INLINE;
                    d->fn.vkCmdBeginRenderPass(cb, &rpbi, sc);
                }
            }
            break;
        }
        case UVK_CMD_END_RENDERING: {
            if (d->has_native_dynr && d->fn.vkCmdEndRendering) d->fn.vkCmdEndRendering(cb);
            else if (d->fn.vkCmdEndRenderPass) d->fn.vkCmdEndRenderPass(cb);
            break;
        }
        default:
            break;
        }
    }
    return rd->err ? VK_ERROR_UNKNOWN : VK_SUCCESS;
}

/* -------- Main Vulkan Dispatch (opcodes 0x4000..0x40FF) -------- */
int ugpu_host_vk_dispatch(ugpu_host_thread_t *th, uint32_t op, uint32_t pkt_flags,
                          const uint8_t *payload, uint32_t plen) {
    ugpu_ring_t *r = &th->ring;

    /* Unwrap 2 MiB bulk staging payload if UGPU_FLAG_BULK is set */
    if (pkt_flags & UGPU_FLAG_BULK) {
        if (plen < 4) {
            int32_t vr = VK_ERROR_UNKNOWN;
            ugpu_host_reply(r, -EINVAL, &vr, sizeof(vr), NULL, 0);
            return -1;
        }
        uint32_t blen = 0;
        memcpy(&blen, payload, 4);
        if (blen > r->bulk_cap) {
            int32_t vr = VK_ERROR_OUT_OF_HOST_MEMORY;
            ugpu_host_reply(r, -EINVAL, &vr, sizeof(vr), NULL, 0);
            return -1;
        }
        payload = r->bulk_buf;
        plen = blen;
    }

    /* Lazy-init host libvulkan.so on first Vulkan RPC */
    pthread_mutex_lock(&g_vk_mtx);
    int vk_ok = (vk_host_init_locked() == 0);
    pthread_mutex_unlock(&g_vk_mtx);

    if (op == UGPU_OP_VK_PROBE) {
        if (!vk_ok) {
            uvk_probe_rep_t rep = {0};
            rep.vk_res = VK_ERROR_INITIALIZATION_FAILED;
            rep.has_vk = 0;
            ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
            return 0;
        }
        uvk_wr_t wr;
        uvk_wr_init(&wr, 4096);
        uvk_probe_rep_t rep = {0};
        rep.vk_res = VK_SUCCESS;
        rep.has_vk = 1;
        rep.api_version = g_vk.api_version;
        rep.num_queue_families = g_vk.num_qfs;
        rep.props_size = (uint32_t)sizeof(VkPhysicalDeviceProperties);
        rep.features_size = (uint32_t)sizeof(VkPhysicalDeviceFeatures);
        rep.mem_props_size = (uint32_t)sizeof(VkPhysicalDeviceMemoryProperties);
        rep.qf_props_size = (uint32_t)(g_vk.num_qfs * sizeof(VkQueueFamilyProperties));
        uvk_wr_bytes(&wr, &rep, sizeof(rep));
        VkPhysicalDeviceProperties adv_props = g_vk.props;
        if (adv_props.limits.maxFragmentDualSrcAttachments == 0)
            adv_props.limits.maxFragmentDualSrcAttachments = 1;
        /* Try-Native-First viewport-array shim (clamped to host maxViewports at pipeline & cmd time)
         * unlocks GL_ARB_viewport_array -> OpenGL 4.2 Core+Compat on single-viewport mobile GPUs. */
        if (adv_props.limits.maxViewports < 16U)
            adv_props.limits.maxViewports = 16U;
        uvk_wr_bytes(&wr, &adv_props, sizeof(adv_props));
        VkPhysicalDeviceFeatures adv_feats = g_vk.features;
        if (g_vk.emu_bcn) adv_feats.textureCompressionBC = VK_TRUE;
        /* Vortek/Zink rasterizer, blend & viewport shims (sanitized at device/pipeline creation)
         * so Mesa Zink unlocks native OpenGL 4.2+ & GLES 3.x across mobile GPUs. */
        adv_feats.depthClamp = VK_TRUE;
        adv_feats.fillModeNonSolid = VK_TRUE;
        adv_feats.logicOp = VK_TRUE;
        adv_feats.dualSrcBlend = VK_TRUE;
        adv_feats.multiViewport = VK_TRUE;
        uvk_wr_bytes(&wr, &adv_feats, sizeof(adv_feats));
        uvk_wr_bytes(&wr, &g_vk.guest_mem_props, sizeof(g_vk.guest_mem_props));
        uvk_wr_bytes(&wr, g_vk.qf_props, rep.qf_props_size);
        ugpu_host_reply(r, 0, wr.buf, (uint32_t)wr.len, NULL, 0);
        uvk_wr_free(&wr);
        return 0;
    }

    if (!vk_ok) {
        int32_t vr = VK_ERROR_INITIALIZATION_FAILED;
        ugpu_host_reply(r, 0, &vr, sizeof(vr), NULL, 0);
        return 0;
    }

    uvk_rd_t rd;
    uvk_rd_init(&rd, payload, plen);

    switch (op) {
    case UGPU_OP_VK_GET_FORMAT_PROPS: {
        uint32_t cnt = uvk_rd_u32(&rd);
        if (rd.err || cnt > 1024) {
            ugpu_host_reply(r, -EINVAL, NULL, 0, NULL, 0);
            return 0;
        }
        uvk_wr_t wr;
        uvk_wr_init(&wr, (size_t)cnt * sizeof(VkFormatProperties) + 4U);
        for (uint32_t i = 0; i < cnt; i++) {
            VkFormat fmt = (VkFormat)uvk_rd_u32(&rd);
            VkFormatProperties fp = {0};
            if (g_vk.emu_bcn && uvk_bcn_is_bc_format(fmt)) {
                uvk_bcn_get_format_props(g_vk.vkGetPhysicalDeviceFormatProperties, g_vk.pd, fmt, &fp);
            } else if (g_vk.vkGetPhysicalDeviceFormatProperties) {
                g_vk.vkGetPhysicalDeviceFormatProperties(g_vk.pd, fmt, &fp);
                if (g_vk.shim_a2r10_vtx_mask) {
                    if ((fmt == VK_FORMAT_A2R10G10B10_SNORM_PACK32   && (g_vk.shim_a2r10_vtx_mask & 1U)) ||
                        (fmt == VK_FORMAT_A2R10G10B10_USCALED_PACK32 && (g_vk.shim_a2r10_vtx_mask & 2U)) ||
                        (fmt == VK_FORMAT_A2R10G10B10_SSCALED_PACK32 && (g_vk.shim_a2r10_vtx_mask & 4U))) {
                        fp.bufferFeatures |= VK_FORMAT_FEATURE_VERTEX_BUFFER_BIT;
                    }
                }
            }
            uvk_wr_bytes(&wr, &fp, sizeof(fp));
        }
        ugpu_host_reply(r, 0, wr.buf, (uint32_t)wr.len, NULL, 0);
        uvk_wr_free(&wr);
        return 0;
    }

    case UGPU_OP_VK_GET_IMAGE_FORMAT_PROPS: {
        uvk_img_fmt_req_t req;
        struct { int32_t vk_res; VkImageFormatProperties props; } rep;
        memset(&rep, 0, sizeof(rep));
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) != 0 || !g_vk.vkGetPhysicalDeviceImageFormatProperties) {
            rep.vk_res = VK_ERROR_FORMAT_NOT_SUPPORTED;
        } else if (g_vk.emu_bcn && uvk_bcn_is_bc_format((VkFormat)req.format)) {
            rep.vk_res = uvk_bcn_get_image_format_props(
                g_vk.vkGetPhysicalDeviceImageFormatProperties, g_vk.pd,
                (VkFormat)req.format, (VkImageType)req.type,
                (VkImageTiling)req.tiling, req.usage, req.flags, &rep.props);
        } else {
            rep.vk_res = g_vk.vkGetPhysicalDeviceImageFormatProperties(
                g_vk.pd, (VkFormat)req.format, (VkImageType)req.type,
                (VkImageTiling)req.tiling, req.usage, req.flags, &rep.props);
        }
        ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
        return 0;
    }

    case UGPU_OP_VK_GET_PD_EXTS: {
        uvk_wr_t wr;
        uvk_wr_init(&wr, 4 + (size_t)g_vk.num_adv_exts * sizeof(VkExtensionProperties));
        uvk_wr_u32(&wr, g_vk.num_adv_exts);
        uvk_wr_bytes(&wr, g_vk.adv_exts, (size_t)g_vk.num_adv_exts * sizeof(VkExtensionProperties));
        ugpu_host_reply(r, 0, wr.buf, (uint32_t)wr.len, NULL, 0);
        uvk_wr_free(&wr);
        return 0;
    }

    case UGPU_OP_VK_GET_PD_PROPS2: {
        uvk_props2_bundle_t rep;
        memset(&rep, 0, sizeof(rep));
        if (g_vk.vkGetPhysicalDeviceProperties2) {
            VkPhysicalDeviceProperties2 p2 = {0};
            p2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
            void **tail = &p2.pNext;
#define P2_CHAIN(bit, cond, fld, stype) do { \
    if (cond) { \
        rep.avail_mask |= (bit); \
        rep.fld.sType = (stype); \
        rep.fld.pNext = NULL; \
        *tail = &rep.fld; \
        tail = &rep.fld.pNext; \
    } \
} while (0)
            P2_CHAIN(UVK_P2_ID,         1,                                             id_props,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES);
            P2_CHAIN(UVK_P2_SUBGROUP,   1,                                             sub_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES);
            P2_CHAIN(UVK_P2_PT_CLIP,    1,                                             pc_props,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_POINT_CLIPPING_PROPERTIES);
            P2_CHAIN(UVK_P2_MULTIVIEW,  1,                                             mv_props,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MULTIVIEW_PROPERTIES);
            P2_CHAIN(UVK_P2_PROT_MEM,   1,                                             pm_props,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROTECTED_MEMORY_PROPERTIES);
            P2_CHAIN(UVK_P2_MAINT3,     1,                                             m3_props,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_3_PROPERTIES);
            P2_CHAIN(UVK_P2_DRIVER,     g_vk.has_driver_props,                         drv_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES);
            P2_CHAIN(UVK_P2_TIMELINE,   host_supports_ext("VK_KHR_timeline_semaphore"),tl_props,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_PROPERTIES);
            P2_CHAIN(UVK_P2_DS_RESOLVE, host_supports_ext("VK_KHR_depth_stencil_resolve"), dsr_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEPTH_STENCIL_RESOLVE_PROPERTIES);
            P2_CHAIN(UVK_P2_FLOAT_CTRL, host_supports_ext("VK_KHR_shader_float_controls"), fc_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FLOAT_CONTROLS_PROPERTIES);
            P2_CHAIN(UVK_P2_CUSTOM_BC,  host_supports_ext("VK_EXT_custom_border_color"), cbc_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_PROPERTIES_EXT);
            P2_CHAIN(UVK_P2_PROVOKING,  host_supports_ext("VK_EXT_provoking_vertex"),  pv_props,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROVOKING_VERTEX_PROPERTIES_EXT);
            P2_CHAIN(UVK_P2_LINE_RAST,  host_supports_ext("VK_EXT_line_rasterization"),lr_props,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_LINE_RASTERIZATION_PROPERTIES_EXT);
            P2_CHAIN(UVK_P2_XFB,        host_supports_ext("VK_EXT_transform_feedback"),tf_props,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TRANSFORM_FEEDBACK_PROPERTIES_EXT);
            P2_CHAIN(UVK_P2_VTX_DIV,    host_supports_ext("VK_EXT_vertex_attribute_divisor"), vad_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VERTEX_ATTRIBUTE_DIVISOR_PROPERTIES_EXT);
            P2_CHAIN(UVK_P2_SUBGROUP_SZ, host_supports_ext("VK_EXT_subgroup_size_control"), sgs_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_PROPERTIES);
            P2_CHAIN(UVK_P2_MAINT4,     host_supports_ext("VK_KHR_maintenance4") || g_vk.raw_api_version >= VK_API_VERSION_1_3, m4_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_4_PROPERTIES);
            P2_CHAIN(UVK_P2_MAINT5,     host_supports_ext("VK_KHR_maintenance5") || g_vk.raw_api_version >= VK_MAKE_API_VERSION(0, 1, 4, 0), m5_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_5_PROPERTIES_KHR);
            P2_CHAIN(UVK_P2_ROB2,       g_vk.has_native_rob2,                          rob2_props, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_PROPERTIES_EXT);
#undef P2_CHAIN
            g_vk.vkGetPhysicalDeviceProperties2(g_vk.pd, &p2);
            /* Always populate maintenance4, maintenance5, robustness2 & vertex_attribute_divisor properties for shims */
            if (!(rep.avail_mask & UVK_P2_MAINT4)) {
                rep.avail_mask |= UVK_P2_MAINT4;
                rep.m4_props.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_4_PROPERTIES;
                rep.m4_props.maxBufferSize = g_vk.props.limits.maxStorageBufferRange
                                             ? (VkDeviceSize)g_vk.props.limits.maxStorageBufferRange : (256ULL << 20);
            }
            if (!(rep.avail_mask & UVK_P2_MAINT5)) {
                rep.avail_mask |= UVK_P2_MAINT5;
                rep.m5_props.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_5_PROPERTIES_KHR;
            }
            if (!(rep.avail_mask & UVK_P2_ROB2)) {
                rep.avail_mask |= UVK_P2_ROB2;
                rep.rob2_props.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_PROPERTIES_EXT;
                rep.rob2_props.robustStorageBufferAccessSizeAlignment = 4;
                rep.rob2_props.robustUniformBufferAccessSizeAlignment = 256;
            }
            if (!(rep.avail_mask & UVK_P2_VTX_DIV)) {
                rep.avail_mask |= UVK_P2_VTX_DIV;
                rep.vad_props.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VERTEX_ATTRIBUTE_DIVISOR_PROPERTIES_EXT;
                rep.vad_props.maxVertexAttribDivisor = 0x7FFFFFFFU;
            }
            /* Zero pNext pointers before shipping across process boundary */
            rep.id_props.pNext = NULL; rep.sub_props.pNext = NULL; rep.pc_props.pNext = NULL;
            rep.mv_props.pNext = NULL; rep.pm_props.pNext = NULL; rep.m3_props.pNext = NULL;
            rep.drv_props.pNext = NULL; rep.tl_props.pNext = NULL; rep.dsr_props.pNext = NULL;
            rep.fc_props.pNext = NULL; rep.cbc_props.pNext = NULL; rep.pv_props.pNext = NULL;
            rep.lr_props.pNext = NULL; rep.tf_props.pNext = NULL; rep.vad_props.pNext = NULL;
            rep.sgs_props.pNext = NULL; rep.m4_props.pNext = NULL; rep.m5_props.pNext = NULL;
            rep.rob2_props.pNext = NULL;
        }
        ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
        return 0;
    }

    case UGPU_OP_VK_GET_PD_FEATURES2: {
        uvk_feats2_bundle_t rep;
        memset(&rep, 0, sizeof(rep));
        if (g_vk.vkGetPhysicalDeviceFeatures2) {
            VkPhysicalDeviceFeatures2 f2 = {0};
            f2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2;
            void **tail = &f2.pNext;
#define F2_CHAIN(bit, cond, fld, stype) do { \
    if (cond) { \
        rep.mask |= (bit); \
        rep.fld.sType = (stype); \
        rep.fld.pNext = NULL; \
        *tail = &rep.fld; \
        tail = &rep.fld.pNext; \
    } \
} while (0)
            F2_CHAIN(UVK_F2_16BIT,        1,                                                    f16,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES);
            F2_CHAIN(UVK_F2_MULTIVIEW,    1,                                                    mv,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MULTIVIEW_FEATURES);
            F2_CHAIN(UVK_F2_VAR_PTR,      1,                                                    vp,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VARIABLE_POINTERS_FEATURES);
            F2_CHAIN(UVK_F2_PROT_MEM,     1,                                                    pm,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROTECTED_MEMORY_FEATURES);
            F2_CHAIN(UVK_F2_YCBCR,        1,                                                    yc,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SAMPLER_YCBCR_CONVERSION_FEATURES);
            F2_CHAIN(UVK_F2_DRAW_PARAMS,  1,                                                    sdp,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_DRAW_PARAMETERS_FEATURES);
            F2_CHAIN(UVK_F2_F16_I8,       host_supports_ext("VK_KHR_shader_float16_int8"),      f16i8,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_FLOAT16_INT8_FEATURES);
            F2_CHAIN(UVK_F2_8BIT,         host_supports_ext("VK_KHR_8bit_storage"),             f8,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_8BIT_STORAGE_FEATURES);
            F2_CHAIN(UVK_F2_TIMELINE,     host_supports_ext("VK_KHR_timeline_semaphore"),       tl,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES);
            F2_CHAIN(UVK_F2_IMAGELESS_FB, host_supports_ext("VK_KHR_imageless_framebuffer"),    ilfb,   VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGELESS_FRAMEBUFFER_FEATURES);
            F2_CHAIN(UVK_F2_SEP_DS_LAY,   host_supports_ext("VK_KHR_separate_depth_stencil_layouts"), sdsl, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SEPARATE_DEPTH_STENCIL_LAYOUTS_FEATURES);
            F2_CHAIN(UVK_F2_UBO_STD,      host_supports_ext("VK_KHR_uniform_buffer_standard_layout"), ubsl, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_UNIFORM_BUFFER_STANDARD_LAYOUT_FEATURES);
            F2_CHAIN(UVK_F2_VK_MEM_MODEL, host_supports_ext("VK_KHR_vulkan_memory_model"),      vmm,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_MEMORY_MODEL_FEATURES);
            F2_CHAIN(UVK_F2_SCALAR_BLK,   host_supports_ext("VK_EXT_scalar_block_layout"),      sbl,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SCALAR_BLOCK_LAYOUT_FEATURES);
            F2_CHAIN(UVK_F2_IDX_U8,       host_supports_ext("VK_EXT_index_type_uint8"),         u8idx,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_INDEX_TYPE_UINT8_FEATURES_EXT);
            F2_CHAIN(UVK_F2_4444_FMTS,    host_supports_ext("VK_EXT_4444_formats"),             f4444,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_4444_FORMATS_FEATURES_EXT);
            F2_CHAIN(UVK_F2_IMG_ROBUST,   host_supports_ext("VK_EXT_image_robustness"),         imgrob, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_ROBUSTNESS_FEATURES_EXT);
            F2_CHAIN(UVK_F2_CUSTOM_BC,    host_supports_ext("VK_EXT_custom_border_color"),      cbc,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_FEATURES_EXT);
            F2_CHAIN(UVK_F2_PROVOKING,    host_supports_ext("VK_EXT_provoking_vertex"),         pv,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROVOKING_VERTEX_FEATURES_EXT);
            F2_CHAIN(UVK_F2_LINE_RAST,    host_supports_ext("VK_EXT_line_rasterization"),       lr,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_LINE_RASTERIZATION_FEATURES_EXT);
            F2_CHAIN(UVK_F2_XFB,          host_supports_ext("VK_EXT_transform_feedback"),       tf,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TRANSFORM_FEEDBACK_FEATURES_EXT);
            F2_CHAIN(UVK_F2_HOST_QRESET,  host_supports_ext("VK_EXT_host_query_reset"),         hqr,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_HOST_QUERY_RESET_FEATURES);
            F2_CHAIN(UVK_F2_VTX_DIV,      host_supports_ext("VK_EXT_vertex_attribute_divisor"), vad,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VERTEX_ATTRIBUTE_DIVISOR_FEATURES_EXT);
            F2_CHAIN(UVK_F2_DEPTH_CLIP,   host_supports_ext("VK_EXT_depth_clip_enable"),        dce,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEPTH_CLIP_ENABLE_FEATURES_EXT);
            F2_CHAIN(UVK_F2_BDA,          host_supports_ext("VK_KHR_buffer_device_address"),    bda,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES);
            F2_CHAIN(UVK_F2_SUBGROUP_EXT, host_supports_ext("VK_KHR_shader_subgroup_extended_types"), sget, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_SUBGROUP_EXTENDED_TYPES_FEATURES);
            F2_CHAIN(UVK_F2_SUBGROUP_SZ,  host_supports_ext("VK_EXT_subgroup_size_control"),    sgs,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_FEATURES);
            F2_CHAIN(UVK_F2_SYNC2,        host_supports_ext("VK_KHR_synchronization2") || g_vk.raw_api_version >= VK_API_VERSION_1_3, sync2, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES);
            F2_CHAIN(UVK_F2_DYNR,         g_vk.has_native_dynr,                                 dynr,   VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES);
            F2_CHAIN(UVK_F2_MAINT4,       host_supports_ext("VK_KHR_maintenance4") || g_vk.raw_api_version >= VK_API_VERSION_1_3, m4, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_4_FEATURES);
            F2_CHAIN(UVK_F2_DEMOTE,       g_vk.has_native_demote,                               demote, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_DEMOTE_TO_HELPER_INVOCATION_FEATURES);
            F2_CHAIN(UVK_F2_MAINT5,       host_supports_ext("VK_KHR_maintenance5") || g_vk.raw_api_version >= VK_MAKE_API_VERSION(0, 1, 4, 0), m5, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_5_FEATURES_KHR);
            F2_CHAIN(UVK_F2_ROB2,         g_vk.has_native_rob2,                                 rob2,   VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT);
#undef F2_CHAIN
            g_vk.vkGetPhysicalDeviceFeatures2(g_vk.pd, &f2);
            /* Never advertise unimplemented samplerYcbcrConversion / protectedMemory:
             * uvk_CreateSamplerYcbcrConversion returns VK_ERROR_FEATURE_NOT_PRESENT and
             * VK_KHR_sampler_ycbcr_conversion is not advertised in device extensions, so
             * returning VK_TRUE causes Vulkan 1.1+ apps (e.g. GTK 4.18 VulkanRenderer)
             * to request the missing extension, fail vkCreateDevice, and fall back to llvmpipe. */
            rep.yc.samplerYcbcrConversion = VK_FALSE;
            rep.pm.protectedMemory = VK_FALSE;
            /* Always report shimmed Vulkan 1.3/1.4 + nullDescriptor features */
            rep.mask |= UVK_F2_SYNC2 | UVK_F2_DYNR | UVK_F2_MAINT4 | UVK_F2_DEMOTE | UVK_F2_MAINT5 | UVK_F2_ROB2;
            rep.sync2.sType  = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES;
            rep.sync2.synchronization2 = VK_TRUE;
            rep.dynr.sType   = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES;
            rep.dynr.dynamicRendering = VK_TRUE;
            rep.m4.sType     = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_4_FEATURES;
            rep.m4.maintenance4 = VK_TRUE;
            rep.demote.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_DEMOTE_TO_HELPER_INVOCATION_FEATURES;
            rep.demote.shaderDemoteToHelperInvocation = VK_TRUE;
            rep.m5.sType     = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_5_FEATURES_KHR;
            rep.m5.maintenance5 = VK_TRUE;
            rep.rob2.sType   = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT;
            rep.rob2.nullDescriptor = VK_TRUE;
            if (!(rep.mask & UVK_F2_VTX_DIV)) {
                rep.mask |= UVK_F2_VTX_DIV;
                rep.vad.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VERTEX_ATTRIBUTE_DIVISOR_FEATURES_EXT;
                rep.vad.vertexAttributeInstanceRateDivisor = VK_TRUE;
                rep.vad.vertexAttributeInstanceRateZeroDivisor = VK_FALSE;
            }
            if (!(rep.mask & UVK_F2_DEPTH_CLIP)) {
                rep.mask |= UVK_F2_DEPTH_CLIP;
                rep.dce.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEPTH_CLIP_ENABLE_FEATURES_EXT;
                rep.dce.depthClipEnable = VK_TRUE;
            }

            rep.f16.pNext = NULL; rep.mv.pNext = NULL; rep.vp.pNext = NULL;
            rep.pm.pNext = NULL; rep.yc.pNext = NULL; rep.sdp.pNext = NULL;
            rep.f16i8.pNext = NULL; rep.f8.pNext = NULL; rep.tl.pNext = NULL;
            rep.ilfb.pNext = NULL; rep.sdsl.pNext = NULL; rep.ubsl.pNext = NULL;
            rep.vmm.pNext = NULL; rep.sbl.pNext = NULL; rep.u8idx.pNext = NULL;
            rep.f4444.pNext = NULL; rep.imgrob.pNext = NULL; rep.cbc.pNext = NULL;
            rep.pv.pNext = NULL; rep.lr.pNext = NULL; rep.tf.pNext = NULL;
            rep.hqr.pNext = NULL; rep.vad.pNext = NULL; rep.dce.pNext = NULL;
            rep.bda.pNext = NULL; rep.sget.pNext = NULL; rep.sgs.pNext = NULL;
            rep.sync2.pNext = NULL; rep.dynr.pNext = NULL; rep.m4.pNext = NULL;
            rep.demote.pNext = NULL; rep.m5.pNext = NULL; rep.rob2.pNext = NULL;
        }
        ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
        return 0;
    }

    case UGPU_OP_VK_CREATE_DEVICE: {
        uvk_create_dev_rep_t rep;
        memset(&rep, 0, sizeof(rep));
        rep.vk_res = VK_ERROR_INITIALIZATION_FAILED;

        uvk_create_dev_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) != 0 || req.num_queue_reqs == 0 ||
            req.num_queue_reqs > UGPU_VK_MAX_QUEUES || req.num_exts > 96) {
            ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
            return 0;
        }

        uvk_queue_req_t qreqs[UGPU_VK_MAX_QUEUES];
        if (uvk_rd_bytes(&rd, qreqs, (size_t)req.num_queue_reqs * sizeof(uvk_queue_req_t)) != 0) {
            ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
            return 0;
        }

        VkPhysicalDeviceFeatures enabled_feats;
        const VkPhysicalDeviceFeatures *p_feats = NULL;
        if (req.has_features) {
            if (uvk_rd_bytes(&rd, &enabled_feats, sizeof(enabled_feats)) != 0) {
                ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
                return 0;
            }
            if (!g_vk.features.textureCompressionBC) enabled_feats.textureCompressionBC = VK_FALSE;
            if (!g_vk.features.depthClamp)           enabled_feats.depthClamp           = VK_FALSE;
            if (!g_vk.features.fillModeNonSolid)     enabled_feats.fillModeNonSolid     = VK_FALSE;
            if (!g_vk.features.logicOp)              enabled_feats.logicOp              = VK_FALSE;
            if (!g_vk.features.dualSrcBlend)         enabled_feats.dualSrcBlend         = VK_FALSE;
            if (!g_vk.features.multiViewport)        enabled_feats.multiViewport        = VK_FALSE;
            p_feats = &enabled_feats;
        }

        char ext_names[96][256];
        const char *host_ext_ptrs[96];
        uint32_t nhost_exts = 0;
        for (uint32_t i = 0; i < req.num_exts && i < 96; i++) {
            if (uvk_rd_bytes(&rd, ext_names[i], 256) != 0) {
                ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
                return 0;
            }
            ext_names[i][255] = '\0';
            /* Never forward guest-implemented extensions to host Android driver */
            if (strcmp(ext_names[i], "VK_KHR_swapchain") == 0 ||
                strcmp(ext_names[i], "VK_KHR_swapchain_mutable_format") == 0 ||
                strcmp(ext_names[i], "VK_KHR_descriptor_update_template") == 0) {
                continue;
            }
            if (host_supports_ext(ext_names[i])) {
                host_ext_ptrs[nhost_exts++] = ext_names[i];
            }
        }
        /* Transparently enable host AHB external memory for zero-copy vkMapMemory slabs */
        if (!g_api.force_memfd && g_api.AHardwareBuffer_allocate &&
            host_supports_ext("VK_ANDROID_external_memory_android_hardware_buffer") &&
            host_supports_ext("VK_EXT_queue_family_foreign") &&
            host_supports_ext("VK_KHR_sampler_ycbcr_conversion")) {
            static const char *const k_ahb_deps[3] = {
                "VK_KHR_sampler_ycbcr_conversion",
                "VK_EXT_queue_family_foreign",
                "VK_ANDROID_external_memory_android_hardware_buffer",
            };
            for (int a = 0; a < 3 && nhost_exts < 96; a++) {
                int dup_e = 0;
                for (uint32_t j = 0; j < nhost_exts; j++) {
                    if (strcmp(host_ext_ptrs[j], k_ahb_deps[a]) == 0) { dup_e = 1; break; }
                }
                if (!dup_e) host_ext_ptrs[nhost_exts++] = k_ahb_deps[a];
            }
        }

        uvk_feats2_bundle_t ef;
        memset(&ef, 0, sizeof(ef));
        if (req.has_ext_feats) {
            if (uvk_rd_bytes(&rd, &ef, sizeof(ef)) != 0) {
                ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
                return 0;
            }
        }

        float prios[UGPU_VK_MAX_QUEUES];
        for (uint32_t i = 0; i < UGPU_VK_MAX_QUEUES; i++) prios[i] = 1.0f;

        VkDeviceQueueCreateInfo qcis[UGPU_VK_MAX_QUEUES];
        memset(qcis, 0, sizeof(qcis));
        for (uint32_t i = 0; i < req.num_queue_reqs; i++) {
            qcis[i].sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
            qcis[i].queueFamilyIndex = qreqs[i].queue_family_index;
            qcis[i].queueCount = qreqs[i].queue_count > UGPU_VK_MAX_QUEUES ? UGPU_VK_MAX_QUEUES : qreqs[i].queue_count;
            qcis[i].pQueuePriorities = prios;
        }

        VkDeviceCreateInfo dci = {0};
        dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
        dci.queueCreateInfoCount = req.num_queue_reqs;
        dci.pQueueCreateInfos = qcis;
        dci.enabledExtensionCount = nhost_exts;
        dci.ppEnabledExtensionNames = nhost_exts ? host_ext_ptrs : NULL;
        dci.pEnabledFeatures = p_feats;

        if (req.has_ext_feats && ef.mask != 0) {
            void *head = NULL;
            void **tail = &head;
#define D_CHAIN(bit, cond, fld, stype) do { \
    if ((ef.mask & (bit)) && (cond)) { \
        ef.fld.sType = (stype); \
        ef.fld.pNext = NULL; \
        *tail = &ef.fld; \
        tail = &ef.fld.pNext; \
    } \
} while (0)
            D_CHAIN(UVK_F2_16BIT,        1,                                                    f16,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES);
            D_CHAIN(UVK_F2_MULTIVIEW,    1,                                                    mv,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MULTIVIEW_FEATURES);
            D_CHAIN(UVK_F2_VAR_PTR,      1,                                                    vp,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VARIABLE_POINTERS_FEATURES);
            D_CHAIN(UVK_F2_PROT_MEM,     1,                                                    pm,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROTECTED_MEMORY_FEATURES);
            D_CHAIN(UVK_F2_YCBCR,        1,                                                    yc,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SAMPLER_YCBCR_CONVERSION_FEATURES);
            D_CHAIN(UVK_F2_DRAW_PARAMS,  1,                                                    sdp,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_DRAW_PARAMETERS_FEATURES);
            D_CHAIN(UVK_F2_F16_I8,       host_supports_ext("VK_KHR_shader_float16_int8"),      f16i8,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_FLOAT16_INT8_FEATURES);
            D_CHAIN(UVK_F2_8BIT,         host_supports_ext("VK_KHR_8bit_storage"),             f8,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_8BIT_STORAGE_FEATURES);
            D_CHAIN(UVK_F2_TIMELINE,     host_supports_ext("VK_KHR_timeline_semaphore"),       tl,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES);
            D_CHAIN(UVK_F2_IMAGELESS_FB, host_supports_ext("VK_KHR_imageless_framebuffer"),    ilfb,   VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGELESS_FRAMEBUFFER_FEATURES);
            D_CHAIN(UVK_F2_SEP_DS_LAY,   host_supports_ext("VK_KHR_separate_depth_stencil_layouts"), sdsl, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SEPARATE_DEPTH_STENCIL_LAYOUTS_FEATURES);
            D_CHAIN(UVK_F2_UBO_STD,      host_supports_ext("VK_KHR_uniform_buffer_standard_layout"), ubsl, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_UNIFORM_BUFFER_STANDARD_LAYOUT_FEATURES);
            D_CHAIN(UVK_F2_VK_MEM_MODEL, host_supports_ext("VK_KHR_vulkan_memory_model"),      vmm,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_MEMORY_MODEL_FEATURES);
            D_CHAIN(UVK_F2_SCALAR_BLK,   host_supports_ext("VK_EXT_scalar_block_layout"),      sbl,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SCALAR_BLOCK_LAYOUT_FEATURES);
            D_CHAIN(UVK_F2_IDX_U8,       host_supports_ext("VK_EXT_index_type_uint8"),         u8idx,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_INDEX_TYPE_UINT8_FEATURES_EXT);
            D_CHAIN(UVK_F2_4444_FMTS,    host_supports_ext("VK_EXT_4444_formats"),             f4444,  VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_4444_FORMATS_FEATURES_EXT);
            D_CHAIN(UVK_F2_IMG_ROBUST,   host_supports_ext("VK_EXT_image_robustness"),         imgrob, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_ROBUSTNESS_FEATURES_EXT);
            D_CHAIN(UVK_F2_CUSTOM_BC,    host_supports_ext("VK_EXT_custom_border_color"),      cbc,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_CUSTOM_BORDER_COLOR_FEATURES_EXT);
            D_CHAIN(UVK_F2_PROVOKING,    host_supports_ext("VK_EXT_provoking_vertex"),         pv,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROVOKING_VERTEX_FEATURES_EXT);
            D_CHAIN(UVK_F2_LINE_RAST,    host_supports_ext("VK_EXT_line_rasterization"),       lr,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_LINE_RASTERIZATION_FEATURES_EXT);
            D_CHAIN(UVK_F2_XFB,          host_supports_ext("VK_EXT_transform_feedback"),       tf,     VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TRANSFORM_FEEDBACK_FEATURES_EXT);
            D_CHAIN(UVK_F2_HOST_QRESET,  host_supports_ext("VK_EXT_host_query_reset"),         hqr,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_HOST_QUERY_RESET_FEATURES);
            D_CHAIN(UVK_F2_VTX_DIV,      host_supports_ext("VK_EXT_vertex_attribute_divisor"), vad,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VERTEX_ATTRIBUTE_DIVISOR_FEATURES_EXT);
            D_CHAIN(UVK_F2_DEPTH_CLIP,   host_supports_ext("VK_EXT_depth_clip_enable"),        dce,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEPTH_CLIP_ENABLE_FEATURES_EXT);
            D_CHAIN(UVK_F2_BDA,          host_supports_ext("VK_KHR_buffer_device_address"),    bda,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES);
            D_CHAIN(UVK_F2_SUBGROUP_EXT, host_supports_ext("VK_KHR_shader_subgroup_extended_types"), sget, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_SUBGROUP_EXTENDED_TYPES_FEATURES);
            D_CHAIN(UVK_F2_SUBGROUP_SZ,  host_supports_ext("VK_EXT_subgroup_size_control"),    sgs,    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_FEATURES);
            D_CHAIN(UVK_F2_SYNC2,        host_supports_ext("VK_KHR_synchronization2") || g_vk.raw_api_version >= VK_API_VERSION_1_3, sync2, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES);
            D_CHAIN(UVK_F2_DYNR,         g_vk.has_native_dynr,                                 dynr,   VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES);
            D_CHAIN(UVK_F2_MAINT4,       host_supports_ext("VK_KHR_maintenance4") || g_vk.raw_api_version >= VK_API_VERSION_1_3, m4, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_4_FEATURES);
            D_CHAIN(UVK_F2_DEMOTE,       g_vk.has_native_demote,                               demote, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_DEMOTE_TO_HELPER_INVOCATION_FEATURES);
            D_CHAIN(UVK_F2_MAINT5,       host_supports_ext("VK_KHR_maintenance5") || g_vk.raw_api_version >= VK_MAKE_API_VERSION(0, 1, 4, 0), m5, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_5_FEATURES_KHR);
            D_CHAIN(UVK_F2_ROB2,         g_vk.has_native_rob2,                                 rob2,   VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT);
#undef D_CHAIN
            dci.pNext = head;
        }

        VkDevice vkdev = VK_NULL_HANDLE;
        VkResult vr = g_vk.vkCreateDevice(g_vk.pd, &dci, NULL, &vkdev);
        if (vr != VK_SUCCESS || !vkdev) {
            rep.vk_res = vr;
            ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
            return 0;
        }

        uvk_host_dev_t *d = (uvk_host_dev_t *)calloc(1, sizeof(*d));
        if (!d) {
            PFN_vkDestroyDevice pdd = (PFN_vkDestroyDevice)g_vk.vkGetDeviceProcAddr(vkdev, "vkDestroyDevice");
            if (pdd) pdd(vkdev, NULL);
            rep.vk_res = VK_ERROR_OUT_OF_HOST_MEMORY;
            ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
            return 0;
        }
        pthread_mutex_init(&d->mtx, NULL);
        d->used = 1;
        d->owner_pid = th->peer_pid;
        d->dev = vkdev;
        load_dev_fns(vkdev, &d->fn);
        d->has_native_dynr = (g_vk.has_native_dynr && d->fn.vkCmdBeginRendering && d->fn.vkCmdEndRendering) ? 1 : 0;

        uint32_t next_qid = 1;
        for (uint32_t i = 0; i < req.num_queue_reqs; i++) {
            for (uint32_t j = 0; j < qcis[i].queueCount && d->num_queues < UGPU_VK_MAX_QUEUES; j++) {
                VkQueue q = VK_NULL_HANDLE;
                d->fn.vkGetDeviceQueue(vkdev, qcis[i].queueFamilyIndex, j, &q);
                uint32_t idx = d->num_queues++;
                d->queues[idx] = q;
                d->queue_ids[idx] = next_qid++;
                rep.queue_ids[idx] = d->queue_ids[idx];
                rep.queue_fams[idx] = qcis[i].queueFamilyIndex;
                rep.queue_idxs[idx] = j;
            }
        }
        rep.num_queues = d->num_queues;

        /* Internal command pool for swapchain image->staging copies */
        d->internal_qf = qcis[0].queueFamilyIndex;
        VkCommandPoolCreateInfo cpci = {0};
        cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
        cpci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
        cpci.queueFamilyIndex = d->internal_qf;
        (void)d->fn.vkCreateCommandPool(vkdev, &cpci, NULL, &d->internal_pool);

        pthread_mutex_lock(&g_vk_mtx);
        int slot = -1;
        for (int i = 0; i < UVK_MAX_DEVICES; i++) {
            if (!g_vk.devs[i]) { slot = i; break; }
        }
        if (slot >= 0) {
            d->id = g_vk.next_dev_id++;
            g_vk.devs[slot] = d;
            rep.dev_id = d->id;
            rep.vk_res = VK_SUCCESS;
        }
        pthread_mutex_unlock(&g_vk_mtx);

        if (slot < 0) {
            destroy_dev_full(d);
            rep.vk_res = VK_ERROR_TOO_MANY_OBJECTS;
        }
        ugpu_host_reply(r, 0, &rep, sizeof(rep), NULL, 0);
        return 0;
    }

    case UGPU_OP_VK_DESTROY_DEVICE: {
        uint32_t dev_id = uvk_rd_u32(&rd);
        uvk_host_dev_t *d = NULL;
        pthread_mutex_lock(&g_vk_mtx);
        for (int i = 0; i < UVK_MAX_DEVICES; i++) {
            if (g_vk.devs[i] && g_vk.devs[i]->id == dev_id) {
                d = g_vk.devs[i];
                g_vk.devs[i] = NULL;
                break;
            }
        }
        pthread_mutex_unlock(&g_vk_mtx);
        if (d) destroy_dev_full(d);
        ugpu_host_reply(r, 0, NULL, 0, NULL, 0);
        return 0;
    }

    default:
        break;
    }

    /* All remaining opcodes start with uint32_t dev_id */
    uint32_t dev_id = 0;
    if (plen < 4) {
        if (pkt_flags & UGPU_FLAG_SYNC) {
            int32_t vr = VK_ERROR_UNKNOWN;
            ugpu_host_reply(r, -EINVAL, &vr, sizeof(vr), NULL, 0);
        }
        return 0;
    }
    memcpy(&dev_id, payload, 4);

    pthread_mutex_lock(&g_vk_mtx);
    uvk_host_dev_t *d = find_dev_locked(dev_id);
    if (d) pthread_mutex_lock(&d->mtx);
    pthread_mutex_unlock(&g_vk_mtx);

    if (!d) {
        if (pkt_flags & UGPU_FLAG_SYNC) {
            int32_t vr = VK_ERROR_DEVICE_LOST;
            ugpu_host_reply(r, 0, &vr, sizeof(vr), NULL, 0);
        }
        return 0;
    }

    /* Helper macro to unlock device mutex and reply (omits H2C reply for async fire-and-forget packets!) */
#define VK_DONE_REP(ptr, sz) do { pthread_mutex_unlock(&d->mtx); if (pkt_flags & UGPU_FLAG_SYNC) ugpu_host_reply(r, 0, (ptr), (uint32_t)(sz), NULL, 0); return 0; } while (0)
#define VK_DONE_RES(vr_val)  do { int32_t _vr = (int32_t)(vr_val); pthread_mutex_unlock(&d->mtx); if (pkt_flags & UGPU_FLAG_SYNC) ugpu_host_reply(r, 0, &_vr, 4, NULL, 0); return 0; } while (0)
#define VK_DONE_EMPTY()      do { pthread_mutex_unlock(&d->mtx); if (pkt_flags & UGPU_FLAG_SYNC) ugpu_host_reply(r, 0, NULL, 0, NULL, 0); return 0; } while (0)

    switch (op) {
    case UGPU_OP_VK_DEVICE_WAIT_IDLE: {
        (void)uvk_rd_u32(&rd); /* dev_id */
        uint32_t sync_cnt = (rd.pos + 4 <= rd.len) ? uvk_rd_u32(&rd) : 0;
        const uvk_mem_range_t *srng = sync_cnt ? (const uvk_mem_range_t *)uvk_rd_ptr(&rd, (size_t)sync_cnt * sizeof(uvk_mem_range_t)) : NULL;
        VkDevice vkdev = d->dev;
        PFN_vkDeviceWaitIdle fn = d->fn.vkDeviceWaitIdle;
        pthread_mutex_unlock(&d->mtx);
        VkResult vr = fn ? fn(vkdev) : VK_SUCCESS;
        pthread_mutex_lock(&d->mtx);
        if (vr == VK_SUCCESS && srng && sync_cnt > 0) (void)sync_h2g_locked(d, srng, sync_cnt, 0, UINT64_MAX);
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_QUEUE_WAIT_IDLE: {
        (void)uvk_rd_u32(&rd);
        uint32_t qid = uvk_rd_u32(&rd);
        uint32_t sync_cnt = (rd.pos + 4 <= rd.len) ? uvk_rd_u32(&rd) : 0;
        const uvk_mem_range_t *srng = sync_cnt ? (const uvk_mem_range_t *)uvk_rd_ptr(&rd, (size_t)sync_cnt * sizeof(uvk_mem_range_t)) : NULL;
        VkQueue q = find_queue_locked(d, qid);
        PFN_vkQueueWaitIdle fn = d->fn.vkQueueWaitIdle;
        pthread_mutex_unlock(&d->mtx);
        VkResult vr = (q && fn) ? fn(q) : VK_ERROR_DEVICE_LOST;
        pthread_mutex_lock(&d->mtx);
        if (vr == VK_SUCCESS && srng && sync_cnt > 0)
            (void)sync_h2g_locked(d, srng, sync_cnt, 0, d->num_queues <= 1 ? UINT64_MAX : 0ULL);
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_QUEUE_SUBMIT: {
        (void)uvk_rd_u32(&rd);
        uint32_t qid = uvk_rd_u32(&rd);
        uint32_t fence_id = uvk_rd_u32(&rd);
        uint32_t sub_cnt = uvk_rd_u32(&rd);
        uint32_t flush_cnt = uvk_rd_u32(&rd);
        if (rd.err || sub_cnt > 128 || flush_cnt > 4096) VK_DONE_RES(VK_ERROR_UNKNOWN);

        if (flush_cnt > 0) {
            const uvk_mem_range_t *frng = (const uvk_mem_range_t *)uvk_rd_ptr(&rd, (size_t)flush_cnt * sizeof(uvk_mem_range_t));
            if (!frng) VK_DONE_RES(VK_ERROR_UNKNOWN);
            (void)sync_g2h_locked(d, frng, flush_cnt);
        }

        VkQueue q = find_queue_locked(d, qid);
        VkFence fence = (VkFence)tab_get(&d->fences, fence_id);
        VkSubmitInfo *subs = sub_cnt ? (VkSubmitInfo *)calloc(sub_cnt, sizeof(VkSubmitInfo)) : NULL;
        VkSemaphore **wsems = sub_cnt ? (VkSemaphore **)calloc(sub_cnt, sizeof(void *)) : NULL;
        VkPipelineStageFlags **wstages = sub_cnt ? (VkPipelineStageFlags **)calloc(sub_cnt, sizeof(void *)) : NULL;
        VkCommandBuffer **cbs = sub_cnt ? (VkCommandBuffer **)calloc(sub_cnt, sizeof(void *)) : NULL;
        VkSemaphore **ssems = sub_cnt ? (VkSemaphore **)calloc(sub_cnt, sizeof(void *)) : NULL;
        VkTimelineSemaphoreSubmitInfo *tls = sub_cnt ? (VkTimelineSemaphoreSubmitInfo *)calloc(sub_cnt, sizeof(*tls)) : NULL;
        uint64_t **tl_wvals = sub_cnt ? (uint64_t **)calloc(sub_cnt, sizeof(void *)) : NULL;
        uint64_t **tl_svals = sub_cnt ? (uint64_t **)calloc(sub_cnt, sizeof(void *)) : NULL;

        d->submit_seq++;
        for (uint32_t i = 0; i < sub_cnt && !rd.err; i++) {
            uint32_t wc = uvk_rd_u32(&rd), cc = uvk_rd_u32(&rd), sc = uvk_rd_u32(&rd), has_tl = uvk_rd_u32(&rd);
            if (rd.err || wc > 1024 || cc > 4096 || sc > 1024) { rd.err = 1; break; }
            subs[i].sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
            subs[i].waitSemaphoreCount = wc;
            subs[i].commandBufferCount = cc;
            subs[i].signalSemaphoreCount = sc;
            if (wc > 0) {
                wsems[i] = (VkSemaphore *)malloc((size_t)wc * sizeof(VkSemaphore));
                wstages[i] = (VkPipelineStageFlags *)malloc((size_t)wc * sizeof(VkPipelineStageFlags));
                for (uint32_t j = 0; j < wc; j++) wsems[i][j] = (VkSemaphore)tab_get(&d->sems, uvk_rd_u32(&rd));
                for (uint32_t j = 0; j < wc; j++) wstages[i][j] = uvk_rd_u32(&rd);
                subs[i].pWaitSemaphores = wsems[i];
                subs[i].pWaitDstStageMask = wstages[i];
            }
            if (cc > 0) {
                cbs[i] = (VkCommandBuffer *)malloc((size_t)cc * sizeof(VkCommandBuffer));
                for (uint32_t j = 0; j < cc; j++) {
                    uint32_t cid = uvk_rd_u32(&rd);
                    cbs[i][j] = (VkCommandBuffer)tab_get(&d->cmd_bufs, cid);
                    apply_cb_writes_locked(d, cid);
                }
                subs[i].pCommandBuffers = cbs[i];
            }
            uint32_t *ssem_ids = NULL;
            if (sc > 0) {
                ssems[i] = (VkSemaphore *)malloc((size_t)sc * sizeof(VkSemaphore));
                ssem_ids = (uint32_t *)malloc((size_t)sc * sizeof(uint32_t));
                for (uint32_t j = 0; j < sc; j++) {
                    uint32_t sid = uvk_rd_u32(&rd);
                    if (ssem_ids) ssem_ids[j] = sid;
                    ssems[i][j] = (VkSemaphore)tab_get(&d->sems, sid);
                }
                subs[i].pSignalSemaphores = ssems[i];
            }
            if (has_tl) {
                uint32_t twc = uvk_rd_u32(&rd), tsc = uvk_rd_u32(&rd);
                if (rd.err || twc > 1024 || tsc > 1024) { free(ssem_ids); rd.err = 1; break; }
                tls[i].sType = VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO;
                tls[i].waitSemaphoreValueCount = twc;
                tls[i].signalSemaphoreValueCount = tsc;
                if (twc > 0) {
                    tl_wvals[i] = (uint64_t *)malloc((size_t)twc * sizeof(uint64_t));
                    uvk_rd_bytes(&rd, tl_wvals[i], (size_t)twc * sizeof(uint64_t));
                    tls[i].pWaitSemaphoreValues = tl_wvals[i];
                }
                if (tsc > 0) {
                    tl_svals[i] = (uint64_t *)malloc((size_t)tsc * sizeof(uint64_t));
                    uvk_rd_bytes(&rd, tl_svals[i], (size_t)tsc * sizeof(uint64_t));
                    tls[i].pSignalSemaphoreValues = tl_svals[i];
                    if (!rd.err && ssem_ids) {
                        uint32_t nsig = sc < tsc ? sc : tsc;
                        for (uint32_t j = 0; j < nsig; j++)
                            set_sem_sig_locked(d, ssem_ids[j], tl_svals[i][j], d->submit_seq);
                    }
                }
                subs[i].pNext = &tls[i];
            }
            free(ssem_ids);
        }
        if (!rd.err && fence_id != 0) set_fence_seq_locked(d, fence_id, d->submit_seq);

        PFN_vkQueueSubmit fn_submit = d->fn.vkQueueSubmit;
        pthread_mutex_unlock(&d->mtx);
        VkResult vr = (!rd.err && q && fn_submit)
            ? fn_submit(q, sub_cnt, subs, fence)
            : VK_ERROR_UNKNOWN;

        for (uint32_t i = 0; i < sub_cnt; i++) {
            free(wsems ? wsems[i] : NULL);
            free(wstages ? wstages[i] : NULL);
            free(cbs ? cbs[i] : NULL);
            free(ssems ? ssems[i] : NULL);
            free(tl_wvals ? tl_wvals[i] : NULL);
            free(tl_svals ? tl_svals[i] : NULL);
        }
        free(wsems); free(wstages); free(cbs); free(ssems);
        free(tl_wvals); free(tl_svals); free(tls); free(subs);
        if (pkt_flags & UGPU_FLAG_SYNC) {
            int32_t _vr = (int32_t)vr;
            ugpu_host_reply(r, 0, &_vr, 4, NULL, 0);
        }
        return 0;
    }

    case UGPU_OP_VK_ALLOC_MEMORY: {
        uvk_alloc_mem_req_t req;
        uvk_alloc_mem_rep_t rep;
        memset(&rep, 0, sizeof(rep));
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) != 0 ||
            req.memory_type_index >= g_vk.guest_mem_props.memoryTypeCount) {
            rep.vk_res = VK_ERROR_OUT_OF_DEVICE_MEMORY;
            VK_DONE_REP(&rep, sizeof(rep));
        }

        uint32_t host_mt = req.memory_type_index;
        VkMemoryPropertyFlags mflags = g_vk.guest_mem_props.memoryTypes[req.memory_type_index].propertyFlags;
        if (g_vk.virt_dev_local) {
            host_mt = (req.memory_type_index == 0U) ? g_vk.virt_dev_host_mt : (req.memory_type_index - 1U);
        }
        VkDeviceMemory vkmem = VK_NULL_HANDLE;
        void *ahb_obj = NULL;
        int ahb_fd = -1;
        uint64_t ahb_sz = 0;
        uint32_t host_coh = !!(mflags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        int zero_copy = 0;

        /* Fast zero-copy path: back >=64 KiB HOST_VISIBLE slabs with AHardwareBuffer BLOB
         * -> guest mmap(/dmabuf) shares exact physical GPU pages with 0 memcpy! */
        if ((mflags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) &&
            !g_api.force_memfd && req.dedicated_image_id == 0 &&
            req.allocation_size >= 65536ULL && req.allocation_size <= (256ULL << 20) &&
            g_api.AHardwareBuffer_allocate && g_api.AHardwareBuffer_release &&
            d->fn.vkGetAndroidHardwareBufferPropertiesANDROID) {
            ugpu_ahb_desc_t adesc;
            memset(&adesc, 0, sizeof(adesc));
            adesc.width = (uint32_t)req.allocation_size;
            adesc.height = 1;
            adesc.layers = 1;
            adesc.format = UVK_AHB_FMT_BLOB;
            adesc.usage = UVK_AHB_USAGE_VK_BLOB;
            if (g_api.AHardwareBuffer_allocate(&adesc, &ahb_obj) == 0 && ahb_obj) {
                uvk_ahb_props_t ahbp;
                memset(&ahbp, 0, sizeof(ahbp));
                ahbp.sType = UVK_STYPE_AHB_PROPS;
                if (d->fn.vkGetAndroidHardwareBufferPropertiesANDROID(d->dev, ahb_obj, &ahbp) == VK_SUCCESS &&
                    ahbp.memoryTypeBits != 0 && ahbp.allocationSize >= req.allocation_size) {
                    ahb_fd = vk_extract_ahb_fd(ahb_obj, &ahb_sz);
                    if (ahb_fd >= 0 && ahb_sz >= req.allocation_size) {
                        uint32_t ahb_mt = find_mem_type(ahbp.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT,
                                                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
                        if (ahb_mt == UINT32_MAX) ahb_mt = (uint32_t)__builtin_ctz(ahbp.memoryTypeBits);
                        uvk_import_ahb_info_t imp = { UVK_STYPE_IMPORT_AHB_INFO, NULL, ahb_obj };
                        VkMemoryDedicatedAllocateInfo dai_ahb = {0};
                        VkMemoryAllocateFlagsInfo afi_ahb = {0};
                        const void *ahb_next = NULL;
                        if (req.dedicated_buffer_id != 0) {
                            dai_ahb.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO;
                            dai_ahb.buffer = (VkBuffer)tab_get(&d->buffers, req.dedicated_buffer_id);
                            if (dai_ahb.buffer) { dai_ahb.pNext = ahb_next; ahb_next = &dai_ahb; }
                        }
                        if (req.alloc_flags != 0) {
                            afi_ahb.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO;
                            afi_ahb.flags = req.alloc_flags;
                            afi_ahb.pNext = ahb_next;
                            ahb_next = &afi_ahb;
                        }
                        imp.pNext = ahb_next;
                        VkMemoryAllocateInfo amai = {0};
                        amai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
                        amai.pNext = &imp;
                        amai.allocationSize = ahbp.allocationSize;
                        amai.memoryTypeIndex = ahb_mt;
                        if (d->fn.vkAllocateMemory(d->dev, &amai, NULL, &vkmem) == VK_SUCCESS && vkmem) {
                            zero_copy = 1;
                            host_coh = !!(g_vk.mem_props.memoryTypes[ahb_mt].propertyFlags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
                        }
                    }
                }
                if (!zero_copy) {
                    if (ahb_fd >= 0) { close(ahb_fd); ahb_fd = -1; }
                    g_api.AHardwareBuffer_release(ahb_obj);
                    ahb_obj = NULL;
                }
            }
        }

        if (!zero_copy) {
            VkMemoryDedicatedAllocateInfo dai = {0};
            dai.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO;
            dai.image = (VkImage)tab_get(&d->images, req.dedicated_image_id);
            dai.buffer = (VkBuffer)tab_get(&d->buffers, req.dedicated_buffer_id);
            VkMemoryAllocateFlagsInfo afi = {0};
            const void *mnext = NULL;
            if (dai.image || dai.buffer) { dai.pNext = mnext; mnext = &dai; }
            if (req.alloc_flags != 0) {
                afi.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO;
                afi.flags = req.alloc_flags;
                afi.pNext = mnext;
                mnext = &afi;
            }

            VkMemoryAllocateInfo mai = {0};
            mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
            mai.allocationSize = req.allocation_size;
            mai.memoryTypeIndex = host_mt;
            mai.pNext = mnext;

            VkResult vr = d->fn.vkAllocateMemory(d->dev, &mai, NULL, &vkmem);
            if (vr != VK_SUCCESS || !vkmem) {
                rep.vk_res = vr;
                VK_DONE_REP(&rep, sizeof(rep));
            }
        }

        uvk_mem_rec_t *mr = (uvk_mem_rec_t *)calloc(1, sizeof(*mr));
        if (!mr) {
            d->fn.vkFreeMemory(d->dev, vkmem, NULL);
            if (ahb_fd >= 0) close(ahb_fd);
            if (ahb_obj && g_api.AHardwareBuffer_release) g_api.AHardwareBuffer_release(ahb_obj);
            rep.vk_res = VK_ERROR_OUT_OF_HOST_MEMORY;
            VK_DONE_REP(&rep, sizeof(rep));
        }
        mr->mem = vkmem;
        mr->ahb = ahb_obj;
        mr->size = zero_copy ? ahb_sz : req.allocation_size;
        mr->shm_fd = -1;
        mr->zero_copy = (uint32_t)zero_copy;
        mr->host_coherent = host_coh;

        int send_fd = -1;
        if (mflags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) {
            mr->is_coherent = !!(mflags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
            if (d->fn.vkMapMemory(d->dev, vkmem, 0, VK_WHOLE_SIZE, 0, &mr->host_ptr) != VK_SUCCESS) {
                if (ahb_fd >= 0) close(ahb_fd);
                destroy_mem_rec_locked(d, mr);
                rep.vk_res = VK_ERROR_MEMORY_MAP_FAILED;
                VK_DONE_REP(&rep, sizeof(rep));
            }
            if (zero_copy) {
                mr->shm_fd = ahb_fd;
                mr->shm_ptr = NULL;
                send_fd = mr->shm_fd;
                rep.has_fd = 1;
                /* bit 0 = guest-visible HOST_COHERENT, bit 1 = zero_copy && host_coherent, bit 2 = zero_copy */
                rep.is_coherent = (mr->is_coherent ? 1U : 0U) | (mr->host_coherent ? 2U : 0U) | 4U;
                rep.mapped_size = ahb_sz;
            } else {
                size_t map_sz = (size_t)req.allocation_size;
                if (map_sz == 0) map_sz = 4096;
                mr->shm_fd = ugpu_create_memfd("uproot_vk_mem", map_sz);
                if (mr->shm_fd < 0) {
                    destroy_mem_rec_locked(d, mr);
                    rep.vk_res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    VK_DONE_REP(&rep, sizeof(rep));
                }
                mr->shm_ptr = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mr->shm_fd, 0);
                if (mr->shm_ptr == MAP_FAILED) {
                    mr->shm_ptr = NULL;
                    destroy_mem_rec_locked(d, mr);
                    rep.vk_res = VK_ERROR_MEMORY_MAP_FAILED;
                    VK_DONE_REP(&rep, sizeof(rep));
                }
                send_fd = mr->shm_fd;
                rep.has_fd = 1;
                rep.is_coherent = mr->is_coherent;
                rep.mapped_size = map_sz;
            }
        }

        uint32_t mid = tab_add(&d->mems, (uint64_t)(uintptr_t)mr);
        if (mid == 0) {
            destroy_mem_rec_locked(d, mr);
            rep.vk_res = VK_ERROR_OUT_OF_HOST_MEMORY;
            VK_DONE_REP(&rep, sizeof(rep));
        }
        rep.vk_res = VK_SUCCESS;
        rep.mem_id = mid;
        if (g_api.verbose) {
            fprintf(stderr, "[vk-mem] ALLOC id=%u mt=%u flags=0x%x size=%llu zc=%u gcoh=%u hcoh=%u\n",
                    mid, req.memory_type_index, mflags, (unsigned long long)req.allocation_size,
                    mr->zero_copy, mr->is_coherent, mr->host_coherent);
            fflush(stderr);
        }

        int dup_fd = (send_fd >= 0) ? dup(send_fd) : -1;
        pthread_mutex_unlock(&d->mtx);
        ugpu_host_reply(r, 0, &rep, sizeof(rep), dup_fd >= 0 ? &dup_fd : NULL, dup_fd >= 0 ? 1 : 0);
        if (dup_fd >= 0) close(dup_fd);
        return 0;
    }

    case UGPU_OP_VK_FREE_MEMORY: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)tab_take(&d->mems, req.obj_id);
            if (mr) destroy_mem_rec_locked(d, mr);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_FLUSH_MEMORY: {
        uvk_mem_ranges_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) != 0 || req.num_ranges > 4096) VK_DONE_RES(VK_ERROR_UNKNOWN);
        const uvk_mem_range_t *rng = req.num_ranges ? (const uvk_mem_range_t *)uvk_rd_ptr(&rd, (size_t)req.num_ranges * sizeof(uvk_mem_range_t)) : NULL;
        VkResult vr = (rng || req.num_ranges == 0) ? sync_g2h_locked(d, rng, req.num_ranges) : VK_ERROR_UNKNOWN;
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_INVALIDATE_MEMORY: {
        uvk_mem_ranges_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) != 0 || req.num_ranges > 4096) VK_DONE_RES(VK_ERROR_UNKNOWN);
        const uvk_mem_range_t *rng = req.num_ranges ? (const uvk_mem_range_t *)uvk_rd_ptr(&rd, (size_t)req.num_ranges * sizeof(uvk_mem_range_t)) : NULL;
        VkResult vr = (rng || req.num_ranges == 0) ? sync_h2g_locked(d, rng, req.num_ranges, 1, 0ULL) : VK_ERROR_UNKNOWN;
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_CREATE_FENCE: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd);
        VkFenceCreateInfo ci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, fl };
        VkFence f = VK_NULL_HANDLE;
        uvk_id_rep_t rep = { d->fn.vkCreateFence(d->dev, &ci, NULL, &f), 0 };
        if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->fences, (uint64_t)f);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_FENCE: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            set_fence_seq_locked(d, req.obj_id, 0ULL);
            VkFence f = (VkFence)tab_take(&d->fences, req.obj_id);
            if (f) d->fn.vkDestroyFence(d->dev, f, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_RESET_FENCES: {
        (void)uvk_rd_u32(&rd);
        uint32_t cnt = uvk_rd_u32(&rd);
        if (rd.err || cnt == 0 || cnt > 256) VK_DONE_RES(VK_ERROR_UNKNOWN);
        VkFence fs[256];
        for (uint32_t i = 0; i < cnt; i++) {
            uint32_t fid = uvk_rd_u32(&rd);
            set_fence_seq_locked(d, fid, 0ULL);
            fs[i] = (VkFence)tab_get(&d->fences, fid);
        }
        VkResult vr = (!rd.err) ? d->fn.vkResetFences(d->dev, cnt, fs) : VK_ERROR_UNKNOWN;
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_GET_FENCE_STATUS: {
        (void)uvk_rd_u32(&rd);
        uint32_t fid = uvk_rd_u32(&rd);
        uint32_t sync_cnt = (rd.pos + 4 <= rd.len) ? uvk_rd_u32(&rd) : 0;
        const uvk_mem_range_t *srng = sync_cnt ? (const uvk_mem_range_t *)uvk_rd_ptr(&rd, (size_t)sync_cnt * sizeof(uvk_mem_range_t)) : NULL;
        VkFence f = (VkFence)tab_get(&d->fences, fid);
        VkResult vr = f ? d->fn.vkGetFenceStatus(d->dev, f) : VK_ERROR_DEVICE_LOST;
        if (vr == VK_SUCCESS && srng && sync_cnt > 0)
            (void)sync_h2g_locked(d, srng, sync_cnt, 0, get_fence_seq_locked(d, fid));
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_WAIT_FENCES: {
        (void)uvk_rd_u32(&rd);
        uint32_t cnt = uvk_rd_u32(&rd);
        uint32_t wait_all = uvk_rd_u32(&rd);
        uint32_t sync_cnt = uvk_rd_u32(&rd);
        uint64_t timeout = uvk_rd_u64(&rd);
        if (rd.err || cnt == 0 || cnt > 256 || sync_cnt > 4096) VK_DONE_RES(VK_ERROR_UNKNOWN);
        VkFence fs[256];
        uint32_t fids[256];
        for (uint32_t i = 0; i < cnt; i++) {
            fids[i] = uvk_rd_u32(&rd);
            fs[i] = (VkFence)tab_get(&d->fences, fids[i]);
        }
        const uvk_mem_range_t *srng = sync_cnt ? (const uvk_mem_range_t *)uvk_rd_ptr(&rd, (size_t)sync_cnt * sizeof(uvk_mem_range_t)) : NULL;
        if (rd.err) VK_DONE_RES(VK_ERROR_UNKNOWN);

        VkDevice vkdev = d->dev;
        PFN_vkWaitForFences fn = d->fn.vkWaitForFences;
        pthread_mutex_unlock(&d->mtx);
        VkResult vr = fn(vkdev, cnt, fs, wait_all ? VK_TRUE : VK_FALSE, timeout);
        if (vr == VK_SUCCESS && srng && sync_cnt > 0) {
            pthread_mutex_lock(&d->mtx);
            uint64_t cseq = 0ULL;
            if (wait_all || cnt == 1) {
                for (uint32_t i = 0; i < cnt; i++) {
                    uint64_t s = get_fence_seq_locked(d, fids[i]);
                    if (s > cseq) cseq = s;
                }
            }
            (void)sync_h2g_locked(d, srng, sync_cnt, 0, cseq);
            pthread_mutex_unlock(&d->mtx);
        }
        if (pkt_flags & UGPU_FLAG_SYNC) {
            int32_t _vr = (int32_t)vr;
            ugpu_host_reply(r, 0, &_vr, 4, NULL, 0);
        }
        return 0;
    }

    case UGPU_OP_VK_CREATE_SEMAPHORE: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd);
        VkSemaphoreTypeCreateInfo tci = {0};
        VkSemaphoreCreateInfo ci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, fl };
        if (rd.pos + 12 <= rd.len) {
            uint32_t stype = uvk_rd_u32(&rd);
            uint64_t ival = uvk_rd_u64(&rd);
            if (!rd.err && stype == (uint32_t)VK_SEMAPHORE_TYPE_TIMELINE) {
                tci.sType = VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO;
                tci.semaphoreType = VK_SEMAPHORE_TYPE_TIMELINE;
                tci.initialValue = ival;
                ci.pNext = &tci;
            }
        }
        VkSemaphore s = VK_NULL_HANDLE;
        uvk_id_rep_t rep = { d->fn.vkCreateSemaphore(d->dev, &ci, NULL, &s), 0 };
        if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->sems, (uint64_t)s);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_SEMAPHORE: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            if (req.obj_id && req.obj_id < d->sem_meta_cap)
                d->sem_metas[req.obj_id] = (uvk_sem_meta_t){ 0ULL, 0ULL };
            VkSemaphore s = (VkSemaphore)tab_take(&d->sems, req.obj_id);
            if (s) d->fn.vkDestroySemaphore(d->dev, s, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_GET_SEM_COUNTER: {
        uvk_dev_obj_req_t req;
        struct { int32_t vk_res; uint32_t _pad; uint64_t value; } rep = { VK_ERROR_DEVICE_LOST, 0, 0 };
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            uint32_t sync_cnt = (rd.pos + 4 <= rd.len) ? uvk_rd_u32(&rd) : 0;
            const uvk_mem_range_t *srng = (sync_cnt && sync_cnt <= 4096)
                ? (const uvk_mem_range_t *)uvk_rd_ptr(&rd, (size_t)sync_cnt * sizeof(uvk_mem_range_t)) : NULL;
            VkSemaphore s = (VkSemaphore)tab_get(&d->sems, req.obj_id);
            if (s && d->fn.vkGetSemaphoreCounterValue) {
                rep.vk_res = d->fn.vkGetSemaphoreCounterValue(d->dev, s, &rep.value);
                if (rep.vk_res == VK_SUCCESS && srng && sync_cnt > 0) {
                    (void)sync_h2g_locked(d, srng, sync_cnt, 0,
                                          get_sem_completed_seq_locked(d, req.obj_id, rep.value));
                }
            }
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_WAIT_SEMAPHORES: {
        (void)uvk_rd_u32(&rd);
        uint32_t flags = uvk_rd_u32(&rd);
        uint32_t cnt = uvk_rd_u32(&rd);
        uint32_t sync_cnt = uvk_rd_u32(&rd);
        uint64_t timeout = uvk_rd_u64(&rd);
        if (rd.err || cnt == 0 || cnt > 256 || sync_cnt > 4096) VK_DONE_RES(VK_ERROR_UNKNOWN);
        VkSemaphore sems[256];
        uint32_t sids[256];
        uint64_t vals[256];
        for (uint32_t i = 0; i < cnt; i++) {
            sids[i] = uvk_rd_u32(&rd);
            sems[i] = (VkSemaphore)tab_get(&d->sems, sids[i]);
        }
        uvk_rd_bytes(&rd, vals, (size_t)cnt * sizeof(uint64_t));
        const uvk_mem_range_t *srng = sync_cnt ? (const uvk_mem_range_t *)uvk_rd_ptr(&rd, (size_t)sync_cnt * sizeof(uvk_mem_range_t)) : NULL;
        if (rd.err || !d->fn.vkWaitSemaphores) VK_DONE_RES(VK_ERROR_UNKNOWN);

        VkSemaphoreWaitInfo wi = {0};
        wi.sType = VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO;
        wi.flags = flags;
        wi.semaphoreCount = cnt;
        wi.pSemaphores = sems;
        wi.pValues = vals;

        VkDevice vkdev = d->dev;
        PFN_vkWaitSemaphores fn = d->fn.vkWaitSemaphores;
        pthread_mutex_unlock(&d->mtx);
        VkResult vr = fn(vkdev, &wi, timeout);
        pthread_mutex_lock(&d->mtx);
        if (vr == VK_SUCCESS && srng && sync_cnt > 0) {
            uint64_t cseq = 0ULL;
            if (!(flags & VK_SEMAPHORE_WAIT_ANY_BIT) || cnt == 1) {
                for (uint32_t i = 0; i < cnt; i++) {
                    uint64_t s = get_sem_completed_seq_locked(d, sids[i], vals[i]);
                    if (s > cseq) cseq = s;
                }
            }
            (void)sync_h2g_locked(d, srng, sync_cnt, 0, cseq);
        }
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_SIGNAL_SEMAPHORE: {
        (void)uvk_rd_u32(&rd);
        uint32_t sid = uvk_rd_u32(&rd);
        uint64_t val = uvk_rd_u64(&rd);
        VkSemaphore s = (VkSemaphore)tab_get(&d->sems, sid);
        VkResult vr = VK_ERROR_DEVICE_LOST;
        if (!rd.err && s && d->fn.vkSignalSemaphore) {
            VkSemaphoreSignalInfo si = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, s, val };
            vr = d->fn.vkSignalSemaphore(d->dev, &si);
        }
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_CREATE_EVENT: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd);
        VkEventCreateInfo ci = { VK_STRUCTURE_TYPE_EVENT_CREATE_INFO, NULL, fl };
        VkEvent ev = VK_NULL_HANDLE;
        uvk_id_rep_t rep = { d->fn.vkCreateEvent(d->dev, &ci, NULL, &ev), 0 };
        if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->events, (uint64_t)ev);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_EVENT: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkEvent ev = (VkEvent)tab_take(&d->events, req.obj_id);
            if (ev) d->fn.vkDestroyEvent(d->dev, ev, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_GET_EVENT_STATUS: {
        uvk_dev_obj_req_t req;
        VkResult vr = VK_ERROR_UNKNOWN;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkEvent ev = (VkEvent)tab_get(&d->events, req.obj_id);
            if (ev) vr = d->fn.vkGetEventStatus(d->dev, ev);
        }
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_SET_EVENT: {
        uvk_dev_obj_req_t req;
        VkResult vr = VK_ERROR_UNKNOWN;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkEvent ev = (VkEvent)tab_get(&d->events, req.obj_id);
            if (ev) vr = d->fn.vkSetEvent(d->dev, ev);
        }
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_RESET_EVENT: {
        uvk_dev_obj_req_t req;
        VkResult vr = VK_ERROR_UNKNOWN;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkEvent ev = (VkEvent)tab_get(&d->events, req.obj_id);
            if (ev) vr = d->fn.vkResetEvent(d->dev, ev);
        }
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_CREATE_BUFFER: {
        uvk_create_buf_req_t req;
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0 && req.qf_count <= UGPU_VK_MAX_QUEUES) {
            const uint32_t *qfs = req.qf_count ? (const uint32_t *)uvk_rd_ptr(&rd, (size_t)req.qf_count * 4U) : NULL;
            if (!rd.err) {
                VkBufferCreateInfo ci = {0};
                ci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
                ci.flags = req.flags;
                ci.size = req.size;
                ci.usage = req.usage;
                if (g_vk.emu_bcn && (ci.usage & VK_BUFFER_USAGE_TRANSFER_SRC_BIT)) {
                    ci.usage |= VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
                }
                ci.sharingMode = (VkSharingMode)req.sharing_mode;
                ci.queueFamilyIndexCount = req.qf_count;
                ci.pQueueFamilyIndices = qfs;
                VkBuffer buf = VK_NULL_HANDLE;
                rep.vk_res = d->fn.vkCreateBuffer(d->dev, &ci, NULL, &buf);
                if (rep.vk_res != VK_SUCCESS && ci.usage != req.usage) {
                    ci.usage = req.usage;
                    rep.vk_res = d->fn.vkCreateBuffer(d->dev, &ci, NULL, &buf);
                }
                if (rep.vk_res == VK_SUCCESS) {
                    rep.obj_id = tab_add(&d->buffers, (uint64_t)buf);
                    if (rep.obj_id) set_buf_size_locked(d, rep.obj_id, req.size);
                }
            }
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_GET_BUF_DEV_ADDR: {
        uvk_dev_obj_req_t req;
        uint64_t addr = 0;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0 && d->fn.vkGetBufferDeviceAddress) {
            VkBuffer b = (VkBuffer)tab_get(&d->buffers, req.obj_id);
            if (b) {
                mark_buf_shader_bound_locked(d, req.obj_id);
                VkBufferDeviceAddressInfo ai = { VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO, NULL, b };
                addr = (uint64_t)d->fn.vkGetBufferDeviceAddress(d->dev, &ai);
            }
        }
        VK_DONE_REP(&addr, sizeof(addr));
    }

    case UGPU_OP_VK_DESTROY_BUFFER: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            set_buf_size_locked(d, req.obj_id, 0ULL);
            VkBuffer b = (VkBuffer)tab_take(&d->buffers, req.obj_id);
            if (b) d->fn.vkDestroyBuffer(d->dev, b, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_GET_BUFFER_MEM_REQS: {
        uvk_dev_obj_req_t req;
        struct { VkMemoryRequirements reqs; uint32_t pref_ded; uint32_t req_ded; } rep;
        memset(&rep, 0, sizeof(rep));
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkBuffer b = (VkBuffer)tab_get(&d->buffers, req.obj_id);
            if (b) {
                if (d->fn.vkGetBufferMemoryRequirements2) {
                    VkBufferMemoryRequirementsInfo2 info = { VK_STRUCTURE_TYPE_BUFFER_MEMORY_REQUIREMENTS_INFO_2, NULL, b };
                    VkMemoryDedicatedRequirements ded = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_REQUIREMENTS, NULL, 0, 0 };
                    VkMemoryRequirements2 m2 = { VK_STRUCTURE_TYPE_MEMORY_REQUIREMENTS_2, &ded, {0} };
                    d->fn.vkGetBufferMemoryRequirements2(d->dev, &info, &m2);
                    rep.reqs = m2.memoryRequirements;
                    rep.pref_ded = ded.prefersDedicatedAllocation;
                    rep.req_ded = ded.requiresDedicatedAllocation;
                } else {
                    d->fn.vkGetBufferMemoryRequirements(d->dev, b, &rep.reqs);
                }
                rep.reqs.memoryTypeBits = vk_host_to_guest_mem_bits(rep.reqs.memoryTypeBits);
            }
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_BIND_BUFFER_MEM: {
        (void)uvk_rd_u32(&rd);
        uint32_t cnt = uvk_rd_u32(&rd);
        const uvk_bind_mem_item_t *items = (const uvk_bind_mem_item_t *)uvk_rd_ptr(&rd, (size_t)cnt * sizeof(*items));
        if (rd.err || !items || cnt == 0 || cnt > 256) VK_DONE_RES(VK_ERROR_UNKNOWN);
        VkResult vr = VK_SUCCESS;
        for (uint32_t i = 0; i < cnt && vr == VK_SUCCESS; i++) {
            VkBuffer b = (VkBuffer)tab_get(&d->buffers, items[i].obj_id);
            uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)tab_get(&d->mems, items[i].mem_id);
            if (!b || !mr) { vr = VK_ERROR_UNKNOWN; break; }
            vr = d->fn.vkBindBufferMemory(d->dev, b, mr->mem, items[i].offset);
            if (vr == VK_SUCCESS) set_buf_bind_locked(d, items[i].obj_id, items[i].mem_id, items[i].offset);
        }
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_CREATE_BUFFER_VIEW: {
        uvk_create_buf_view_req_t req;
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkBufferViewCreateInfo ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_BUFFER_VIEW_CREATE_INFO;
            ci.flags = req.flags;
            ci.buffer = (VkBuffer)tab_get(&d->buffers, req.buf_id);
            ci.format = (VkFormat)req.format;
            ci.offset = req.offset;
            ci.range = req.range;
            VkBufferView bv = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateBufferView(d->dev, &ci, NULL, &bv);
            if (rep.vk_res == VK_SUCCESS) {
                rep.obj_id = tab_add(&d->buf_views, (uint64_t)bv);
                if (rep.obj_id) set_bv_buf_locked(d, rep.obj_id, req.buf_id);
            }
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_BUFFER_VIEW: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            set_bv_buf_locked(d, req.obj_id, 0U);
            VkBufferView bv = (VkBufferView)tab_take(&d->buf_views, req.obj_id);
            if (bv) d->fn.vkDestroyBufferView(d->dev, bv, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_IMAGE: {
        uvk_create_img_req_t req;
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0 && req.qf_count <= UGPU_VK_MAX_QUEUES) {
            const uint32_t *qfs = req.qf_count ? (const uint32_t *)uvk_rd_ptr(&rd, (size_t)req.qf_count * 4U) : NULL;
            VkImageStencilUsageCreateInfo suci = {0};
            VkImageFormatListCreateInfo flci = {0};
            const void *pnext = NULL;
            if (!rd.err && rd.pos + 4 <= rd.len) {
                uint32_t emask = uvk_rd_u32(&rd);
                if (emask & 1U) {
                    suci.sType = VK_STRUCTURE_TYPE_IMAGE_STENCIL_USAGE_CREATE_INFO;
                    suci.stencilUsage = uvk_rd_u32(&rd);
                    suci.pNext = pnext;
                    pnext = &suci;
                }
                if (emask & 2U) {
                    uint32_t fc = uvk_rd_u32(&rd);
                    if (fc > 0 && fc <= 64) {
                        const VkFormat *fmts = (const VkFormat *)uvk_rd_ptr(&rd, (size_t)fc * sizeof(VkFormat));
                        if (fmts) {
                            flci.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO;
                            flci.viewFormatCount = fc;
                            flci.pViewFormats = fmts;
                            flci.pNext = pnext;
                            pnext = &flci;
                        }
                    }
                }
            }
            if (!rd.err) {
                int is_bcn = (g_vk.emu_bcn && uvk_bcn_is_bc_format((VkFormat)req.format));
                VkFormat host_fmt = is_bcn ? uvk_bcn_host_image_format((VkFormat)req.format) : (VkFormat)req.format;
                VkFormat xlat_flist[66];
                if (is_bcn && flci.viewFormatCount > 0 && flci.pViewFormats) {
                    uint32_t out_fc = 0;
                    int has_hfmt = 0;
                    for (uint32_t fi = 0; fi < flci.viewFormatCount && out_fc < 64; fi++) {
                        VkFormat vf = uvk_bcn_is_bc_format(flci.pViewFormats[fi])
                                      ? uvk_bcn_host_view_format(flci.pViewFormats[fi])
                                      : flci.pViewFormats[fi];
                        int dup = 0;
                        for (uint32_t fj = 0; fj < out_fc; fj++) if (xlat_flist[fj] == vf) { dup = 1; break; }
                        if (!dup) xlat_flist[out_fc++] = vf;
                        if (vf == host_fmt) has_hfmt = 1;
                    }
                    if (!has_hfmt && out_fc < 65) xlat_flist[out_fc++] = host_fmt;
                    flci.viewFormatCount = out_fc;
                    flci.pViewFormats = xlat_flist;
                }
                VkImageCreateInfo ci = {0};
                ci.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
                ci.pNext = pnext;
                ci.flags = req.flags;
                ci.imageType = (VkImageType)req.image_type;
                ci.format = host_fmt;
                ci.extent.width = req.width;
                ci.extent.height = req.height;
                ci.extent.depth = req.depth;
                ci.mipLevels = req.mip_levels;
                ci.arrayLayers = req.array_layers;
                ci.samples = (VkSampleCountFlagBits)req.samples;
                ci.tiling = (VkImageTiling)req.tiling;
                ci.usage = req.usage;
                if (is_bcn) {
                    ci.flags &= ~VK_IMAGE_CREATE_BLOCK_TEXEL_VIEW_COMPATIBLE_BIT;
                    if (uvk_bcn_is_srgb_format((VkFormat)req.format)) {
                        ci.flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
                    }
                    if (ci.imageType == VK_IMAGE_TYPE_3D) {
                        ci.flags |= VK_IMAGE_CREATE_2D_ARRAY_COMPATIBLE_BIT;
                    }
                    ci.usage |= VK_IMAGE_USAGE_STORAGE_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
                }
                ci.sharingMode = (VkSharingMode)req.sharing_mode;
                ci.queueFamilyIndexCount = req.qf_count;
                ci.pQueueFamilyIndices = qfs;
                ci.initialLayout = vk_xlat_layout((VkImageLayout)req.initial_layout);
                VkImage im = VK_NULL_HANDLE;
                rep.vk_res = d->fn.vkCreateImage(d->dev, &ci, NULL, &im);
                if (rep.vk_res == VK_SUCCESS) {
                    rep.obj_id = tab_add(&d->images, (uint64_t)im);
                    if (rep.obj_id) {
                        set_img_meta_locked(d, rep.obj_id, req.width, req.height, req.depth,
                                            (VkSampleCountFlagBits)req.samples, host_fmt);
                        if (is_bcn) {
                            uvk_bcn_ctx_t *bctx = ensure_bcn_ctx_locked(d);
                            if (bctx) {
                                (void)uvk_bcn_register_image(bctx, rep.obj_id, im,
                                    (VkFormat)req.format, (VkImageType)req.image_type,
                                    req.width, req.height, req.depth,
                                    req.mip_levels, req.array_layers, req.usage);
                            }
                        }
                    }
                }
            }
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_IMAGE: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            if (d->bcn) uvk_bcn_unregister_image(d->bcn, req.obj_id);
            VkImage im = (VkImage)tab_take(&d->images, req.obj_id);
            if (im) d->fn.vkDestroyImage(d->dev, im, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_GET_IMAGE_MEM_REQS: {
        uvk_dev_obj_req_t req;
        struct { VkMemoryRequirements reqs; uint32_t pref_ded; uint32_t req_ded; } rep;
        memset(&rep, 0, sizeof(rep));
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkImage im = (VkImage)tab_get(&d->images, req.obj_id);
            if (im) {
                if (d->fn.vkGetImageMemoryRequirements2) {
                    VkImageMemoryRequirementsInfo2 info = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_REQUIREMENTS_INFO_2, NULL, im };
                    VkMemoryDedicatedRequirements ded = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_REQUIREMENTS, NULL, 0, 0 };
                    VkMemoryRequirements2 m2 = { VK_STRUCTURE_TYPE_MEMORY_REQUIREMENTS_2, &ded, {0} };
                    d->fn.vkGetImageMemoryRequirements2(d->dev, &info, &m2);
                    rep.reqs = m2.memoryRequirements;
                    rep.pref_ded = ded.prefersDedicatedAllocation;
                    rep.req_ded = ded.requiresDedicatedAllocation;
                } else {
                    d->fn.vkGetImageMemoryRequirements(d->dev, im, &rep.reqs);
                }
                rep.reqs.memoryTypeBits = vk_host_to_guest_mem_bits(rep.reqs.memoryTypeBits);
            }
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_GET_IMAGE_SUBRES_LAYOUT: {
        (void)uvk_rd_u32(&rd);
        uint32_t iid = uvk_rd_u32(&rd);
        VkImageSubresource sub;
        sub.aspectMask = uvk_rd_u32(&rd);
        sub.mipLevel = uvk_rd_u32(&rd);
        sub.arrayLayer = uvk_rd_u32(&rd);
        VkSubresourceLayout lay = {0};
        VkImage im = (VkImage)tab_get(&d->images, iid);
        if (!rd.err && im && d->fn.vkGetImageSubresourceLayout)
            d->fn.vkGetImageSubresourceLayout(d->dev, im, &sub, &lay);
        VK_DONE_REP(&lay, sizeof(lay));
    }

    case UGPU_OP_VK_BIND_IMAGE_MEM: {
        (void)uvk_rd_u32(&rd);
        uint32_t cnt = uvk_rd_u32(&rd);
        const uvk_bind_mem_item_t *items = (const uvk_bind_mem_item_t *)uvk_rd_ptr(&rd, (size_t)cnt * sizeof(*items));
        if (rd.err || !items || cnt == 0 || cnt > 256) VK_DONE_RES(VK_ERROR_UNKNOWN);
        VkResult vr = VK_SUCCESS;
        for (uint32_t i = 0; i < cnt && vr == VK_SUCCESS; i++) {
            VkImage im = (VkImage)tab_get(&d->images, items[i].obj_id);
            uvk_mem_rec_t *mr = (uvk_mem_rec_t *)(uintptr_t)tab_get(&d->mems, items[i].mem_id);
            if (!im || !mr) { vr = VK_ERROR_UNKNOWN; break; }
            vr = d->fn.vkBindImageMemory(d->dev, im, mr->mem, items[i].offset);
            if (vr == VK_SUCCESS) {
                mr->img_bound = 1U;
                if (items[i].obj_id && items[i].obj_id < d->img_meta_cap)
                    d->img_metas[items[i].obj_id].mem_id = items[i].mem_id;
            }
        }
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_CREATE_IMAGE_VIEW: {
        uvk_create_img_view_req_t req;
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkImageViewUsageCreateInfo uci = {0};
            VkImageViewCreateInfo ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
            VkFormat view_fmt = (VkFormat)req.format;
            VkImageUsageFlags u_ovr = req.usage_override;
            VkImageUsageFlags bcn_gusage = 0;
            int is_bcn_view = (g_vk.emu_bcn && uvk_bcn_is_bc_format(view_fmt));
            int is_bcn_img = (d->bcn && uvk_bcn_get_image_info(d->bcn, req.img_id, NULL, &bcn_gusage, NULL, NULL, NULL));
            if (is_bcn_view) {
                view_fmt = uvk_bcn_host_view_format(view_fmt);
                if (uvk_bcn_is_srgb_format((VkFormat)req.format)) {
                    VkImageUsageFlags eff = u_ovr ? u_ovr : (is_bcn_img && bcn_gusage ? bcn_gusage : VK_IMAGE_USAGE_SAMPLED_BIT);
                    eff &= ~VK_IMAGE_USAGE_STORAGE_BIT;
                    if (eff == 0) eff = VK_IMAGE_USAGE_SAMPLED_BIT;
                    u_ovr = eff;
                }
            }
            if (u_ovr != 0) {
                uci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_USAGE_CREATE_INFO;
                uci.usage = u_ovr;
                ci.pNext = &uci;
            }
            ci.flags = req.flags;
            ci.image = (VkImage)tab_get(&d->images, req.img_id);
            ci.viewType = (VkImageViewType)req.view_type;
            ci.format = view_fmt;
            ci.components.r = (VkComponentSwizzle)req.comp_r;
            ci.components.g = (VkComponentSwizzle)req.comp_g;
            ci.components.b = (VkComponentSwizzle)req.comp_b;
            ci.components.a = (VkComponentSwizzle)req.comp_a;
            ci.subresourceRange.aspectMask = req.aspect_mask;
            ci.subresourceRange.baseMipLevel = req.base_mip_level;
            ci.subresourceRange.levelCount = req.level_count;
            ci.subresourceRange.baseArrayLayer = req.base_array_layer;
            ci.subresourceRange.layerCount = req.layer_count;
            VkImageView iv = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateImageView(d->dev, &ci, NULL, &iv);
            if (rep.vk_res == VK_SUCCESS) {
                rep.obj_id = tab_add(&d->img_views, (uint64_t)iv);
                if (rep.obj_id) {
                    set_iv_meta_locked(d, rep.obj_id, req.img_id, view_fmt,
                                       req.base_mip_level, req.layer_count);
                }
            }
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_IMAGE_VIEW: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkImageView iv = (VkImageView)tab_take(&d->img_views, req.obj_id);
            if (iv) {
                dynr_invalidate_iv_locked(d, iv);
                d->fn.vkDestroyImageView(d->dev, iv, NULL);
            }
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_SAMPLER: {
        uvk_create_sampler_req_t req;
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkSamplerCustomBorderColorCreateInfoEXT cbci = {0};
            VkSamplerCreateInfo ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO;
            if (req.has_custom_border) {
                cbci.sType = VK_STRUCTURE_TYPE_SAMPLER_CUSTOM_BORDER_COLOR_CREATE_INFO_EXT;
                memcpy(&cbci.customBorderColor, req.custom_border_rgba, sizeof(req.custom_border_rgba));
                cbci.format = (VkFormat)req.custom_border_fmt;
                ci.pNext = &cbci;
            }
            ci.flags = req.flags;
            ci.magFilter = (VkFilter)req.mag_filter;
            ci.minFilter = (VkFilter)req.min_filter;
            ci.mipmapMode = (VkSamplerMipmapMode)req.mipmap_mode;
            ci.addressModeU = (VkSamplerAddressMode)req.addr_u;
            ci.addressModeV = (VkSamplerAddressMode)req.addr_v;
            ci.addressModeW = (VkSamplerAddressMode)req.addr_w;
            ci.mipLodBias = req.mip_lod_bias;
            ci.anisotropyEnable = req.anisotropy_enable;
            ci.maxAnisotropy = req.max_anisotropy;
            ci.compareEnable = req.compare_enable;
            ci.compareOp = (VkCompareOp)req.compare_op;
            ci.minLod = req.min_lod;
            ci.maxLod = req.max_lod;
            ci.borderColor = (VkBorderColor)req.border_color;
            ci.unnormalizedCoordinates = req.unnormalized_coords;
            VkSampler s = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateSampler(d->dev, &ci, NULL, &s);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->samplers, (uint64_t)s);
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_SAMPLER: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkSampler s = (VkSampler)tab_take(&d->samplers, req.obj_id);
            if (s) d->fn.vkDestroySampler(d->dev, s, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_SHADER_MODULE: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd);
        uint32_t csz = uvk_rd_u32(&rd);
        (void)uvk_rd_u32(&rd); /* pad */
        const uint32_t *code = (const uint32_t *)uvk_rd_ptr(&rd, csz);
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (!rd.err && code && csz >= 4 && (csz & 3U) == 0) {
            uint32_t out_sz = 0;
            uint32_t *patched = vk_patch_spirv_for_host(code, csz, &out_sz);
            if (patched) {
                VkShaderModuleCreateInfo ci = {0};
                ci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
                ci.flags = fl;
                ci.codeSize = out_sz;
                ci.pCode = patched;
                VkShaderModule sm = VK_NULL_HANDLE;
                rep.vk_res = d->fn.vkCreateShaderModule(d->dev, &ci, NULL, &sm);
                if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->shaders, (uint64_t)sm);
                free(patched);
            }
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_SHADER_MODULE: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkShaderModule sm = (VkShaderModule)tab_take(&d->shaders, req.obj_id);
            if (sm) d->fn.vkDestroyShaderModule(d->dev, sm, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_DESC_SET_LAYOUT: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd);
        uint32_t bc = uvk_rd_u32(&rd);
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (rd.err || bc > 1024) VK_DONE_REP(&rep, sizeof(rep));

        VkDescriptorSetLayoutBinding *bs = bc ? (VkDescriptorSetLayoutBinding *)calloc(bc, sizeof(*bs)) : NULL;
        VkSampler **isamps = bc ? (VkSampler **)calloc(bc, sizeof(void *)) : NULL;
        for (uint32_t i = 0; i < bc && !rd.err; i++) {
            bs[i].binding = uvk_rd_u32(&rd);
            bs[i].descriptorType = (VkDescriptorType)uvk_rd_u32(&rd);
            bs[i].descriptorCount = uvk_rd_u32(&rd);
            bs[i].stageFlags = uvk_rd_u32(&rd);
            uint32_t has_imm = uvk_rd_u32(&rd);
            if (has_imm && bs[i].descriptorCount > 0 && bs[i].descriptorCount <= 256) {
                isamps[i] = (VkSampler *)malloc((size_t)bs[i].descriptorCount * sizeof(VkSampler));
                for (uint32_t j = 0; j < bs[i].descriptorCount; j++)
                    isamps[i][j] = (VkSampler)tab_get(&d->samplers, uvk_rd_u32(&rd));
                bs[i].pImmutableSamplers = isamps[i];
            }
        }
        if (!rd.err) {
            VkDescriptorSetLayoutCreateInfo ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
            ci.flags = fl;
            ci.bindingCount = bc;
            ci.pBindings = bs;
            VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateDescriptorSetLayout(d->dev, &ci, NULL, &dsl);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->ds_layouts, (uint64_t)dsl);
        }
        for (uint32_t i = 0; i < bc && isamps; i++) free(isamps[i]);
        free(isamps); free(bs);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_DESC_SET_LAYOUT: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkDescriptorSetLayout dsl = (VkDescriptorSetLayout)tab_take(&d->ds_layouts, req.obj_id);
            if (dsl) d->fn.vkDestroyDescriptorSetLayout(d->dev, dsl, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_PIPELINE_LAYOUT: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd), sc = uvk_rd_u32(&rd), pc = uvk_rd_u32(&rd);
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (rd.err || sc > 64 || pc > 64) VK_DONE_REP(&rep, sizeof(rep));
        VkDescriptorSetLayout dsls[64];
        for (uint32_t i = 0; i < sc; i++) dsls[i] = (VkDescriptorSetLayout)tab_get(&d->ds_layouts, uvk_rd_u32(&rd));
        const VkPushConstantRange *pcr = pc ? (const VkPushConstantRange *)uvk_rd_ptr(&rd, (size_t)pc * sizeof(VkPushConstantRange)) : NULL;
        if (!rd.err) {
            VkPipelineLayoutCreateInfo ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
            ci.flags = fl;
            ci.setLayoutCount = sc;
            ci.pSetLayouts = sc ? dsls : NULL;
            ci.pushConstantRangeCount = pc;
            ci.pPushConstantRanges = pcr;
            VkPipelineLayout pl = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreatePipelineLayout(d->dev, &ci, NULL, &pl);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->pipe_layouts, (uint64_t)pl);
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_PIPELINE_LAYOUT: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkPipelineLayout pl = (VkPipelineLayout)tab_take(&d->pipe_layouts, req.obj_id);
            if (pl) d->fn.vkDestroyPipelineLayout(d->dev, pl, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_PIPELINE_CACHE: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd), dsz = uvk_rd_u32(&rd);
        (void)uvk_rd_u32(&rd);
        const void *data = dsz ? uvk_rd_ptr(&rd, dsz) : NULL;
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (!rd.err) {
            VkPipelineCacheCreateInfo ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO;
            ci.flags = fl;
            ci.initialDataSize = dsz;
            ci.pInitialData = data;
            VkPipelineCache pc = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreatePipelineCache(d->dev, &ci, NULL, &pc);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->pipe_caches, (uint64_t)pc);
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_PIPELINE_CACHE: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkPipelineCache pc = (VkPipelineCache)tab_take(&d->pipe_caches, req.obj_id);
            if (pc) d->fn.vkDestroyPipelineCache(d->dev, pc, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_GET_PIPELINE_CACHE_DATA: {
        (void)uvk_rd_u32(&rd);
        uint32_t cid = uvk_rd_u32(&rd), max_sz = uvk_rd_u32(&rd);
        VkPipelineCache pc = (VkPipelineCache)tab_get(&d->pipe_caches, cid);
        uvk_wr_t wr;
        uvk_wr_init(&wr, 64);
        if (!pc || !d->fn.vkGetPipelineCacheData) {
            uvk_wr_i32(&wr, VK_ERROR_UNKNOWN); uvk_wr_u32(&wr, 0); uvk_wr_u32(&wr, 0);
        } else {
            size_t total = 0;
            VkResult vr = d->fn.vkGetPipelineCacheData(d->dev, pc, &total, NULL);
            if (vr != VK_SUCCESS || max_sz == 0) {
                uvk_wr_i32(&wr, vr); uvk_wr_u32(&wr, (uint32_t)total); uvk_wr_u32(&wr, 0);
            } else {
                size_t cap = r->h2c_cap - 32U;
                size_t get_sz = max_sz < cap ? max_sz : cap;
                if (get_sz > total) get_sz = total;
                void *tmp = malloc(get_sz ? get_sz : 1);
                vr = tmp ? d->fn.vkGetPipelineCacheData(d->dev, pc, &get_sz, tmp) : VK_ERROR_OUT_OF_HOST_MEMORY;
                uvk_wr_i32(&wr, vr);
                uvk_wr_u32(&wr, (uint32_t)total);
                uvk_wr_u32(&wr, (vr == VK_SUCCESS || vr == VK_INCOMPLETE) ? (uint32_t)get_sz : 0);
                if (tmp && (vr == VK_SUCCESS || vr == VK_INCOMPLETE) && get_sz > 0)
                    uvk_wr_bytes(&wr, tmp, get_sz);
                free(tmp);
            }
        }
        pthread_mutex_unlock(&d->mtx);
        ugpu_host_reply(r, 0, wr.buf, (uint32_t)wr.len, NULL, 0);
        uvk_wr_free(&wr);
        return 0;
    }

    case UGPU_OP_VK_MERGE_PIPELINE_CACHES: {
        (void)uvk_rd_u32(&rd);
        uint32_t dst_id = uvk_rd_u32(&rd), sc = uvk_rd_u32(&rd);
        if (rd.err || sc == 0 || sc > 64) VK_DONE_RES(VK_ERROR_UNKNOWN);
        VkPipelineCache srcs[64];
        for (uint32_t i = 0; i < sc; i++) srcs[i] = (VkPipelineCache)tab_get(&d->pipe_caches, uvk_rd_u32(&rd));
        VkPipelineCache dst = (VkPipelineCache)tab_get(&d->pipe_caches, dst_id);
        VkResult vr = (!rd.err && dst) ? d->fn.vkMergePipelineCaches(d->dev, dst, sc, srcs) : VK_ERROR_UNKNOWN;
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_CREATE_RENDER_PASS: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd), ac = uvk_rd_u32(&rd), sc = uvk_rd_u32(&rd), dc = uvk_rd_u32(&rd);
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (rd.err || ac > 64 || sc > 64 || dc > 256) VK_DONE_REP(&rep, sizeof(rep));

        VkAttachmentDescription *atts = ac ? (VkAttachmentDescription *)calloc(ac, sizeof(*atts)) : NULL;
        if (ac > 0 && uvk_rd_bytes(&rd, atts, (size_t)ac * sizeof(*atts)) == 0) {
            for (uint32_t i = 0; i < ac; i++) {
                atts[i].initialLayout = vk_xlat_layout(atts[i].initialLayout);
                atts[i].finalLayout   = vk_xlat_layout(atts[i].finalLayout);
            }
        }
        VkSubpassDescription *subs = sc ? (VkSubpassDescription *)calloc(sc, sizeof(*subs)) : NULL;
        VkAttachmentReference **in_r = sc ? (VkAttachmentReference **)calloc(sc, sizeof(void *)) : NULL;
        VkAttachmentReference **co_r = sc ? (VkAttachmentReference **)calloc(sc, sizeof(void *)) : NULL;
        VkAttachmentReference **re_r = sc ? (VkAttachmentReference **)calloc(sc, sizeof(void *)) : NULL;
        VkAttachmentReference **ds_r = sc ? (VkAttachmentReference **)calloc(sc, sizeof(void *)) : NULL;
        uint32_t **pr_r = sc ? (uint32_t **)calloc(sc, sizeof(void *)) : NULL;

        for (uint32_t i = 0; i < sc && !rd.err; i++) {
            subs[i].flags = uvk_rd_u32(&rd);
            subs[i].pipelineBindPoint = (VkPipelineBindPoint)uvk_rd_u32(&rd);
            uint32_t inc = uvk_rd_u32(&rd), colc = uvk_rd_u32(&rd);
            uint32_t has_res = uvk_rd_u32(&rd), has_ds = uvk_rd_u32(&rd), prc = uvk_rd_u32(&rd);
            if (rd.err || inc > 64 || colc > 64 || prc > 64) { rd.err = 1; break; }
            subs[i].inputAttachmentCount = inc;
            subs[i].colorAttachmentCount = colc;
            subs[i].preserveAttachmentCount = prc;
            if (inc > 0) {
                in_r[i] = (VkAttachmentReference *)malloc((size_t)inc * sizeof(VkAttachmentReference));
                uvk_rd_bytes(&rd, in_r[i], (size_t)inc * sizeof(VkAttachmentReference));
                for (uint32_t j = 0; j < inc; j++) in_r[i][j].layout = vk_xlat_layout(in_r[i][j].layout);
                subs[i].pInputAttachments = in_r[i];
            }
            if (colc > 0) {
                co_r[i] = (VkAttachmentReference *)malloc((size_t)colc * sizeof(VkAttachmentReference));
                uvk_rd_bytes(&rd, co_r[i], (size_t)colc * sizeof(VkAttachmentReference));
                for (uint32_t j = 0; j < colc; j++) co_r[i][j].layout = vk_xlat_layout(co_r[i][j].layout);
                subs[i].pColorAttachments = co_r[i];
            }
            if (has_res && colc > 0) {
                re_r[i] = (VkAttachmentReference *)malloc((size_t)colc * sizeof(VkAttachmentReference));
                uvk_rd_bytes(&rd, re_r[i], (size_t)colc * sizeof(VkAttachmentReference));
                for (uint32_t j = 0; j < colc; j++) re_r[i][j].layout = vk_xlat_layout(re_r[i][j].layout);
                subs[i].pResolveAttachments = re_r[i];
            }
            if (has_ds) {
                ds_r[i] = (VkAttachmentReference *)malloc(sizeof(VkAttachmentReference));
                uvk_rd_bytes(&rd, ds_r[i], sizeof(VkAttachmentReference));
                ds_r[i]->layout = vk_xlat_layout(ds_r[i]->layout);
                subs[i].pDepthStencilAttachment = ds_r[i];
            }
            if (prc > 0) {
                pr_r[i] = (uint32_t *)malloc((size_t)prc * 4U);
                uvk_rd_bytes(&rd, pr_r[i], (size_t)prc * 4U);
                subs[i].pPreserveAttachments = pr_r[i];
            }
        }
        const VkSubpassDependency *deps = dc ? (const VkSubpassDependency *)uvk_rd_ptr(&rd, (size_t)dc * sizeof(VkSubpassDependency)) : NULL;
        if (!rd.err) {
            VkRenderPassCreateInfo ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
            ci.flags = fl;
            ci.attachmentCount = ac;
            ci.pAttachments = atts;
            ci.subpassCount = sc;
            ci.pSubpasses = subs;
            ci.dependencyCount = dc;
            ci.pDependencies = deps;
            VkRenderPass rp = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateRenderPass(d->dev, &ci, NULL, &rp);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->render_passes, (uint64_t)rp);
        }
        for (uint32_t i = 0; i < sc; i++) {
            free(in_r ? in_r[i] : NULL); free(co_r ? co_r[i] : NULL);
            free(re_r ? re_r[i] : NULL); free(ds_r ? ds_r[i] : NULL);
            free(pr_r ? pr_r[i] : NULL);
        }
        free(in_r); free(co_r); free(re_r); free(ds_r); free(pr_r); free(subs); free(atts);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_RENDER_PASS: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkRenderPass rp = (VkRenderPass)tab_take(&d->render_passes, req.obj_id);
            if (rp) d->fn.vkDestroyRenderPass(d->dev, rp, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_GET_RENDER_AREA_GRAN: {
        uvk_dev_obj_req_t req;
        VkExtent2D ex = { 1, 1 };
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkRenderPass rp = (VkRenderPass)tab_get(&d->render_passes, req.obj_id);
            if (rp && d->fn.vkGetRenderAreaGranularity)
                d->fn.vkGetRenderAreaGranularity(d->dev, rp, &ex);
        }
        VK_DONE_REP(&ex, sizeof(ex));
    }

    case UGPU_OP_VK_CREATE_RENDER_PASS2: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd), ac = uvk_rd_u32(&rd), sc = uvk_rd_u32(&rd);
        uint32_t dc = uvk_rd_u32(&rd), cmc = uvk_rd_u32(&rd);
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (rd.err || ac > 64 || sc > 64 || dc > 256 || cmc > 64 || !d->fn.vkCreateRenderPass2) {
            VK_DONE_REP(&rep, sizeof(rep));
        }

        VkAttachmentDescription2 *atts = ac ? (VkAttachmentDescription2 *)calloc(ac, sizeof(*atts)) : NULL;
        for (uint32_t i = 0; i < ac && !rd.err; i++) {
            atts[i].sType = VK_STRUCTURE_TYPE_ATTACHMENT_DESCRIPTION_2;
            atts[i].flags = uvk_rd_u32(&rd);
            atts[i].format = (VkFormat)uvk_rd_u32(&rd);
            atts[i].samples = (VkSampleCountFlagBits)uvk_rd_u32(&rd);
            atts[i].loadOp = (VkAttachmentLoadOp)uvk_rd_u32(&rd);
            atts[i].storeOp = (VkAttachmentStoreOp)uvk_rd_u32(&rd);
            atts[i].stencilLoadOp = (VkAttachmentLoadOp)uvk_rd_u32(&rd);
            atts[i].stencilStoreOp = (VkAttachmentStoreOp)uvk_rd_u32(&rd);
            atts[i].initialLayout = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&rd));
            atts[i].finalLayout   = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&rd));
        }

        VkSubpassDescription2 *subs = sc ? (VkSubpassDescription2 *)calloc(sc, sizeof(*subs)) : NULL;
        VkAttachmentReference2 **in_r = sc ? (VkAttachmentReference2 **)calloc(sc, sizeof(void *)) : NULL;
        VkAttachmentReference2 **co_r = sc ? (VkAttachmentReference2 **)calloc(sc, sizeof(void *)) : NULL;
        VkAttachmentReference2 **re_r = sc ? (VkAttachmentReference2 **)calloc(sc, sizeof(void *)) : NULL;
        VkAttachmentReference2 **ds_r = sc ? (VkAttachmentReference2 **)calloc(sc, sizeof(void *)) : NULL;
        VkAttachmentReference2 **dsres_r = sc ? (VkAttachmentReference2 **)calloc(sc, sizeof(void *)) : NULL;
        VkSubpassDescriptionDepthStencilResolve *dsres_ext = sc ? (VkSubpassDescriptionDepthStencilResolve *)calloc(sc, sizeof(*dsres_ext)) : NULL;
        uint32_t **pr_r = sc ? (uint32_t **)calloc(sc, sizeof(void *)) : NULL;

        for (uint32_t i = 0; i < sc && !rd.err; i++) {
            subs[i].sType = VK_STRUCTURE_TYPE_SUBPASS_DESCRIPTION_2;
            subs[i].flags = uvk_rd_u32(&rd);
            subs[i].pipelineBindPoint = (VkPipelineBindPoint)uvk_rd_u32(&rd);
            subs[i].viewMask = uvk_rd_u32(&rd);
            uint32_t inc = uvk_rd_u32(&rd), colc = uvk_rd_u32(&rd);
            uint32_t has_res = uvk_rd_u32(&rd), has_ds = uvk_rd_u32(&rd), prc = uvk_rd_u32(&rd), has_dsres = uvk_rd_u32(&rd);
            if (rd.err || inc > 64 || colc > 64 || prc > 64) { rd.err = 1; break; }
            subs[i].inputAttachmentCount = inc;
            subs[i].colorAttachmentCount = colc;
            subs[i].preserveAttachmentCount = prc;
            if (inc > 0) {
                in_r[i] = (VkAttachmentReference2 *)calloc(inc, sizeof(VkAttachmentReference2));
                for (uint32_t j = 0; j < inc; j++) {
                    in_r[i][j].sType = VK_STRUCTURE_TYPE_ATTACHMENT_REFERENCE_2;
                    in_r[i][j].attachment = uvk_rd_u32(&rd);
                    in_r[i][j].layout = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&rd));
                    in_r[i][j].aspectMask = uvk_rd_u32(&rd);
                }
                subs[i].pInputAttachments = in_r[i];
            }
            if (colc > 0) {
                co_r[i] = (VkAttachmentReference2 *)calloc(colc, sizeof(VkAttachmentReference2));
                for (uint32_t j = 0; j < colc; j++) {
                    co_r[i][j].sType = VK_STRUCTURE_TYPE_ATTACHMENT_REFERENCE_2;
                    co_r[i][j].attachment = uvk_rd_u32(&rd);
                    co_r[i][j].layout = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&rd));
                    co_r[i][j].aspectMask = uvk_rd_u32(&rd);
                }
                subs[i].pColorAttachments = co_r[i];
            }
            if (has_res && colc > 0) {
                re_r[i] = (VkAttachmentReference2 *)calloc(colc, sizeof(VkAttachmentReference2));
                for (uint32_t j = 0; j < colc; j++) {
                    re_r[i][j].sType = VK_STRUCTURE_TYPE_ATTACHMENT_REFERENCE_2;
                    re_r[i][j].attachment = uvk_rd_u32(&rd);
                    re_r[i][j].layout = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&rd));
                    re_r[i][j].aspectMask = uvk_rd_u32(&rd);
                }
                subs[i].pResolveAttachments = re_r[i];
            }
            if (has_ds) {
                ds_r[i] = (VkAttachmentReference2 *)calloc(1, sizeof(VkAttachmentReference2));
                ds_r[i]->sType = VK_STRUCTURE_TYPE_ATTACHMENT_REFERENCE_2;
                ds_r[i]->attachment = uvk_rd_u32(&rd);
                ds_r[i]->layout = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&rd));
                ds_r[i]->aspectMask = uvk_rd_u32(&rd);
                subs[i].pDepthStencilAttachment = ds_r[i];
            }
            if (prc > 0) {
                pr_r[i] = (uint32_t *)malloc((size_t)prc * 4U);
                uvk_rd_bytes(&rd, pr_r[i], (size_t)prc * 4U);
                subs[i].pPreserveAttachments = pr_r[i];
            }
            if (has_dsres) {
                dsres_ext[i].sType = VK_STRUCTURE_TYPE_SUBPASS_DESCRIPTION_DEPTH_STENCIL_RESOLVE;
                dsres_ext[i].depthResolveMode = (VkResolveModeFlagBits)uvk_rd_u32(&rd);
                dsres_ext[i].stencilResolveMode = (VkResolveModeFlagBits)uvk_rd_u32(&rd);
                uint32_t has_att = uvk_rd_u32(&rd);
                if (has_att) {
                    dsres_r[i] = (VkAttachmentReference2 *)calloc(1, sizeof(VkAttachmentReference2));
                    dsres_r[i]->sType = VK_STRUCTURE_TYPE_ATTACHMENT_REFERENCE_2;
                    dsres_r[i]->attachment = uvk_rd_u32(&rd);
                    dsres_r[i]->layout = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&rd));
                    dsres_r[i]->aspectMask = uvk_rd_u32(&rd);
                    dsres_ext[i].pDepthStencilResolveAttachment = dsres_r[i];
                }
                subs[i].pNext = &dsres_ext[i];
            }
        }

        VkSubpassDependency2 *deps = dc ? (VkSubpassDependency2 *)calloc(dc, sizeof(*deps)) : NULL;
        for (uint32_t i = 0; i < dc && !rd.err; i++) {
            deps[i].sType = VK_STRUCTURE_TYPE_SUBPASS_DEPENDENCY_2;
            deps[i].srcSubpass = uvk_rd_u32(&rd);
            deps[i].dstSubpass = uvk_rd_u32(&rd);
            deps[i].srcStageMask = uvk_rd_u32(&rd);
            deps[i].dstStageMask = uvk_rd_u32(&rd);
            deps[i].srcAccessMask = uvk_rd_u32(&rd);
            deps[i].dstAccessMask = uvk_rd_u32(&rd);
            deps[i].dependencyFlags = uvk_rd_u32(&rd);
            deps[i].viewOffset = uvk_rd_i32(&rd);
        }
        const uint32_t *cmasks = cmc ? (const uint32_t *)uvk_rd_ptr(&rd, (size_t)cmc * 4U) : NULL;

        if (!rd.err) {
            VkRenderPassCreateInfo2 ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO_2;
            ci.flags = fl;
            ci.attachmentCount = ac;
            ci.pAttachments = atts;
            ci.subpassCount = sc;
            ci.pSubpasses = subs;
            ci.dependencyCount = dc;
            ci.pDependencies = deps;
            ci.correlatedViewMaskCount = cmc;
            ci.pCorrelatedViewMasks = cmasks;
            VkRenderPass rp = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateRenderPass2(d->dev, &ci, NULL, &rp);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->render_passes, (uint64_t)rp);
        }
        for (uint32_t i = 0; i < sc; i++) {
            free(in_r ? in_r[i] : NULL); free(co_r ? co_r[i] : NULL);
            free(re_r ? re_r[i] : NULL); free(ds_r ? ds_r[i] : NULL);
            free(dsres_r ? dsres_r[i] : NULL); free(pr_r ? pr_r[i] : NULL);
        }
        free(in_r); free(co_r); free(re_r); free(ds_r); free(dsres_r);
        free(dsres_ext); free(pr_r); free(subs); free(deps); free(atts);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_CREATE_FRAMEBUFFER: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd), rpid = uvk_rd_u32(&rd), ac = uvk_rd_u32(&rd);
        uint32_t w = uvk_rd_u32(&rd), h = uvk_rd_u32(&rd), lays = uvk_rd_u32(&rd);
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (rd.err || ac > 64) VK_DONE_REP(&rep, sizeof(rep));
        int is_imageless = !!(fl & VK_FRAMEBUFFER_CREATE_IMAGELESS_BIT);
        VkImageView ivs[64];
        if (!is_imageless) {
            for (uint32_t i = 0; i < ac; i++) ivs[i] = (VkImageView)tab_get(&d->img_views, uvk_rd_u32(&rd));
        }
        VkFramebufferAttachmentsCreateInfo fac = {0};
        VkFramebufferAttachmentImageInfo fai[64];
        memset(fai, 0, sizeof(fai));
        int has_fac = 0;
        if (!rd.err && rd.pos + 4 <= rd.len) {
            uint32_t faic = uvk_rd_u32(&rd);
            if (faic > 0 && faic <= 64) {
                fac.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_ATTACHMENTS_CREATE_INFO;
                fac.attachmentImageInfoCount = faic;
                fac.pAttachmentImageInfos = fai;
                for (uint32_t i = 0; i < faic && !rd.err; i++) {
                    fai[i].sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_ATTACHMENT_IMAGE_INFO;
                    fai[i].flags = uvk_rd_u32(&rd);
                    fai[i].usage = uvk_rd_u32(&rd);
                    fai[i].width = uvk_rd_u32(&rd);
                    fai[i].height = uvk_rd_u32(&rd);
                    fai[i].layerCount = uvk_rd_u32(&rd);
                    uint32_t vfc = uvk_rd_u32(&rd);
                    fai[i].viewFormatCount = vfc;
                    if (vfc > 0 && vfc <= 64) {
                        fai[i].pViewFormats = (const VkFormat *)uvk_rd_ptr(&rd, (size_t)vfc * sizeof(VkFormat));
                    } else if (vfc > 64) {
                        rd.err = 1;
                    }
                }
                has_fac = 1;
            }
        }
        if (!rd.err) {
            VkFramebufferCreateInfo ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
            ci.pNext = has_fac ? &fac : NULL;
            ci.flags = fl;
            ci.renderPass = (VkRenderPass)tab_get(&d->render_passes, rpid);
            ci.attachmentCount = ac;
            ci.pAttachments = (!is_imageless && ac) ? ivs : NULL;
            ci.width = w; ci.height = h; ci.layers = lays;
            VkFramebuffer fb = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateFramebuffer(d->dev, &ci, NULL, &fb);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->framebuffers, (uint64_t)fb);
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_FRAMEBUFFER: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkFramebuffer fb = (VkFramebuffer)tab_take(&d->framebuffers, req.obj_id);
            if (fb) d->fn.vkDestroyFramebuffer(d->dev, fb, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_GRAPHICS_PIPE: {
        (void)uvk_rd_u32(&rd);
        uint32_t cache_id = uvk_rd_u32(&rd), flags = uvk_rd_u32(&rd), stage_cnt = uvk_rd_u32(&rd);
        uint32_t layout_id = uvk_rd_u32(&rd), rp_id = uvk_rd_u32(&rd), subpass = uvk_rd_u32(&rd);
        uint32_t base_id = uvk_rd_u32(&rd);
        int32_t  base_idx = uvk_rd_i32(&rd);
        uint32_t pmask = uvk_rd_u32(&rd);
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (rd.err || stage_cnt == 0 || stage_cnt > 16) VK_DONE_REP(&rep, sizeof(rep));

        VkPipelineShaderStageCreateInfo stages[16];
        uvk_stage_alloc_t sallocs[16];
        memset(sallocs, 0, sizeof(sallocs));
        for (uint32_t i = 0; i < stage_cnt; i++) {
            if (read_shader_stage(&rd, d, &stages[i], &sallocs[i]) != 0) { rd.err = 1; break; }
        }

        VkPipelineVertexInputStateCreateInfo vi = { VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO, NULL, 0, 0, NULL, 0, NULL };
        VkPipelineInputAssemblyStateCreateInfo ia = { VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO, NULL, 0, 0, 0 };
        VkPipelineTessellationStateCreateInfo ts = { VK_STRUCTURE_TYPE_PIPELINE_TESSELLATION_STATE_CREATE_INFO, NULL, 0, 0 };
        VkPipelineViewportStateCreateInfo vp = { VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO, NULL, 0, 0, NULL, 0, NULL };
        VkPipelineRasterizationStateCreateInfo rs = { VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO, NULL, 0, 0, 0, 0, 0, 0, 0, 0.f, 0.f, 0.f, 1.f };
        VkPipelineMultisampleStateCreateInfo ms = { VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO, NULL, 0, VK_SAMPLE_COUNT_1_BIT, 0, 0.f, NULL, 0, 0 };
        VkPipelineDepthStencilStateCreateInfo ds = { VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO, NULL, 0, 0, 0, 0, 0, 0, {0}, {0}, 0.f, 1.f };
        VkPipelineColorBlendStateCreateInfo cb = { VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO, NULL, 0, 0, 0, 0, NULL, {0} };
        VkPipelineDynamicStateCreateInfo dyn = { VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO, NULL, 0, 0, NULL };
        VkSampleMask smask[2] = { 0xFFFFFFFFU, 0xFFFFFFFFU };

        VkPipelineVertexInputDivisorStateCreateInfoEXT vi_div = {0};
        VkVertexInputAttributeDescription vi_attrs_san[64];
        if (!rd.err && (pmask & (1U << 0))) {
            vi.flags = uvk_rd_u32(&rd);
            vi.vertexBindingDescriptionCount = uvk_rd_u32(&rd);
            vi.vertexAttributeDescriptionCount = uvk_rd_u32(&rd);
            if (vi.vertexBindingDescriptionCount)
                vi.pVertexBindingDescriptions = (const VkVertexInputBindingDescription *)uvk_rd_ptr(&rd, (size_t)vi.vertexBindingDescriptionCount * sizeof(VkVertexInputBindingDescription));
            if (vi.vertexAttributeDescriptionCount) {
                vi.pVertexAttributeDescriptions = (const VkVertexInputAttributeDescription *)uvk_rd_ptr(&rd, (size_t)vi.vertexAttributeDescriptionCount * sizeof(VkVertexInputAttributeDescription));
                if (g_vk.shim_a2r10_vtx_mask && vi.pVertexAttributeDescriptions &&
                    vi.vertexAttributeDescriptionCount <= 64U) {
                    int need_remap = 0;
                    for (uint32_t ai = 0; ai < vi.vertexAttributeDescriptionCount; ai++) {
                        VkFormat af = vi.pVertexAttributeDescriptions[ai].format;
                        if ((af == VK_FORMAT_A2R10G10B10_SNORM_PACK32   && (g_vk.shim_a2r10_vtx_mask & 1U)) ||
                            (af == VK_FORMAT_A2R10G10B10_USCALED_PACK32 && (g_vk.shim_a2r10_vtx_mask & 2U)) ||
                            (af == VK_FORMAT_A2R10G10B10_SSCALED_PACK32 && (g_vk.shim_a2r10_vtx_mask & 4U))) {
                            need_remap = 1;
                            break;
                        }
                    }
                    if (need_remap) {
                        memcpy(vi_attrs_san, vi.pVertexAttributeDescriptions,
                               (size_t)vi.vertexAttributeDescriptionCount * sizeof(VkVertexInputAttributeDescription));
                        for (uint32_t ai = 0; ai < vi.vertexAttributeDescriptionCount; ai++) {
                            if (vi_attrs_san[ai].format == VK_FORMAT_A2R10G10B10_SNORM_PACK32 && (g_vk.shim_a2r10_vtx_mask & 1U))
                                vi_attrs_san[ai].format = VK_FORMAT_A2B10G10R10_SNORM_PACK32;
                            else if (vi_attrs_san[ai].format == VK_FORMAT_A2R10G10B10_USCALED_PACK32 && (g_vk.shim_a2r10_vtx_mask & 2U))
                                vi_attrs_san[ai].format = VK_FORMAT_A2B10G10R10_USCALED_PACK32;
                            else if (vi_attrs_san[ai].format == VK_FORMAT_A2R10G10B10_SSCALED_PACK32 && (g_vk.shim_a2r10_vtx_mask & 4U))
                                vi_attrs_san[ai].format = VK_FORMAT_A2B10G10R10_SSCALED_PACK32;
                        }
                        vi.pVertexAttributeDescriptions = vi_attrs_san;
                    }
                }
            }
            uint32_t div_cnt = uvk_rd_u32(&rd);
            if (div_cnt > 0 && div_cnt <= 64) {
                vi_div.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_DIVISOR_STATE_CREATE_INFO_EXT;
                vi_div.vertexBindingDivisorCount = div_cnt;
                vi_div.pVertexBindingDivisors = (const VkVertexInputBindingDivisorDescriptionEXT *)uvk_rd_ptr(&rd, (size_t)div_cnt * sizeof(VkVertexInputBindingDivisorDescriptionEXT));
                if (host_supports_ext("VK_EXT_vertex_attribute_divisor")) {
                    vi.pNext = &vi_div;
                }
            }
        }
        if (!rd.err && (pmask & (1U << 1))) {
            ia.flags = uvk_rd_u32(&rd);
            ia.topology = (VkPrimitiveTopology)uvk_rd_u32(&rd);
            ia.primitiveRestartEnable = uvk_rd_u32(&rd);
        }
        if (!rd.err && (pmask & (1U << 2))) {
            ts.flags = uvk_rd_u32(&rd);
            ts.patchControlPoints = uvk_rd_u32(&rd);
        }
        if (!rd.err && (pmask & (1U << 3))) {
            vp.flags = uvk_rd_u32(&rd);
            vp.viewportCount = uvk_rd_u32(&rd);
            uint32_t has_v = uvk_rd_u32(&rd);
            vp.scissorCount = uvk_rd_u32(&rd);
            uint32_t has_s = uvk_rd_u32(&rd);
            if (has_v && vp.viewportCount)
                vp.pViewports = (const VkViewport *)uvk_rd_ptr(&rd, (size_t)vp.viewportCount * sizeof(VkViewport));
            if (has_s && vp.scissorCount)
                vp.pScissors = (const VkRect2D *)uvk_rd_ptr(&rd, (size_t)vp.scissorCount * sizeof(VkRect2D));
        }
        VkPipelineRasterizationProvokingVertexStateCreateInfoEXT rs_pv = {0};
        VkPipelineRasterizationLineStateCreateInfoEXT rs_line = {0};
        VkPipelineRasterizationStateStreamCreateInfoEXT rs_stream = {0};
        VkPipelineRasterizationDepthClipStateCreateInfoEXT rs_dce = {0};
        if (!rd.err && (pmask & (1U << 4))) {
            rs.flags = uvk_rd_u32(&rd);
            rs.depthClampEnable = uvk_rd_u32(&rd);
            rs.rasterizerDiscardEnable = uvk_rd_u32(&rd);
            rs.polygonMode = (VkPolygonMode)uvk_rd_u32(&rd);
            rs.cullMode = uvk_rd_u32(&rd);
            rs.frontFace = (VkFrontFace)uvk_rd_u32(&rd);
            rs.depthBiasEnable = uvk_rd_u32(&rd);
            rs.depthBiasConstantFactor = uvk_rd_f32(&rd);
            rs.depthBiasClamp = uvk_rd_f32(&rd);
            rs.depthBiasSlopeFactor = uvk_rd_f32(&rd);
            rs.lineWidth = uvk_rd_f32(&rd);
            uint32_t rs_pmask = uvk_rd_u32(&rd);
            const void *rs_pnext = NULL;
            if (rs_pmask & 1U) {
                rs_pv.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_PROVOKING_VERTEX_STATE_CREATE_INFO_EXT;
                rs_pv.provokingVertexMode = (VkProvokingVertexModeEXT)uvk_rd_u32(&rd);
                rs_pv.pNext = rs_pnext;
                rs_pnext = &rs_pv;
            }
            if (rs_pmask & 2U) {
                rs_line.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_LINE_STATE_CREATE_INFO_EXT;
                rs_line.lineRasterizationMode = (VkLineRasterizationModeEXT)uvk_rd_u32(&rd);
                rs_line.stippledLineEnable = uvk_rd_u32(&rd);
                rs_line.lineStippleFactor = uvk_rd_u32(&rd);
                rs_line.lineStipplePattern = (uint16_t)uvk_rd_u32(&rd);
                rs_line.pNext = rs_pnext;
                rs_pnext = &rs_line;
            }
            if (rs_pmask & 4U) {
                rs_stream.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_STREAM_CREATE_INFO_EXT;
                rs_stream.flags = uvk_rd_u32(&rd);
                rs_stream.rasterizationStream = uvk_rd_u32(&rd);
                rs_stream.pNext = rs_pnext;
                rs_pnext = &rs_stream;
            }
            if (rs_pmask & 8U) {
                rs_dce.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_DEPTH_CLIP_STATE_CREATE_INFO_EXT;
                rs_dce.flags = uvk_rd_u32(&rd);
                rs_dce.depthClipEnable = uvk_rd_u32(&rd);
                if (host_supports_ext("VK_EXT_depth_clip_enable")) {
                    rs_dce.pNext = rs_pnext;
                    rs_pnext = &rs_dce;
                }
            }
            rs.pNext = rs_pnext;
        }
        if (!rd.err && (pmask & (1U << 5))) {
            ms.flags = uvk_rd_u32(&rd);
            ms.rasterizationSamples = (VkSampleCountFlagBits)uvk_rd_u32(&rd);
            ms.sampleShadingEnable = uvk_rd_u32(&rd);
            ms.minSampleShading = uvk_rd_f32(&rd);
            uint32_t hm = uvk_rd_u32(&rd);
            smask[0] = uvk_rd_u32(&rd);
            smask[1] = uvk_rd_u32(&rd);
            if (hm) ms.pSampleMask = smask;
            ms.alphaToCoverageEnable = uvk_rd_u32(&rd);
            ms.alphaToOneEnable = uvk_rd_u32(&rd);
        }
        if (!rd.err && (pmask & (1U << 6))) {
            ds.flags = uvk_rd_u32(&rd);
            ds.depthTestEnable = uvk_rd_u32(&rd);
            ds.depthWriteEnable = uvk_rd_u32(&rd);
            ds.depthCompareOp = (VkCompareOp)uvk_rd_u32(&rd);
            ds.depthBoundsTestEnable = uvk_rd_u32(&rd);
            ds.stencilTestEnable = uvk_rd_u32(&rd);
            uvk_rd_bytes(&rd, &ds.front, sizeof(VkStencilOpState));
            uvk_rd_bytes(&rd, &ds.back, sizeof(VkStencilOpState));
            ds.minDepthBounds = uvk_rd_f32(&rd);
            ds.maxDepthBounds = uvk_rd_f32(&rd);
        }
        if (!rd.err && (pmask & (1U << 7))) {
            cb.flags = uvk_rd_u32(&rd);
            cb.logicOpEnable = uvk_rd_u32(&rd);
            cb.logicOp = (VkLogicOp)uvk_rd_u32(&rd);
            cb.attachmentCount = uvk_rd_u32(&rd);
            uvk_rd_bytes(&rd, cb.blendConstants, sizeof(cb.blendConstants));
            if (cb.attachmentCount)
                cb.pAttachments = (const VkPipelineColorBlendAttachmentState *)uvk_rd_ptr(&rd, (size_t)cb.attachmentCount * sizeof(VkPipelineColorBlendAttachmentState));
        }
        if (!rd.err && (pmask & (1U << 8))) {
            dyn.flags = uvk_rd_u32(&rd);
            dyn.dynamicStateCount = uvk_rd_u32(&rd);
            if (dyn.dynamicStateCount)
                dyn.pDynamicStates = (const VkDynamicState *)uvk_rd_ptr(&rd, (size_t)dyn.dynamicStateCount * sizeof(VkDynamicState));
        }

        /* Tahap 3C: Optional VkPipelineRenderingCreateInfo (pmask bit 9) */
        VkPipelineRenderingCreateInfo prci = {0};
        VkFormat pr_col_fmts[8];
        int has_prci = 0;
        if (!rd.err && (pmask & (1U << 9))) {
            prci.sType = VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO;
            prci.viewMask = uvk_rd_u32(&rd);
            prci.colorAttachmentCount = uvk_rd_u32(&rd);
            if (prci.colorAttachmentCount > 8) prci.colorAttachmentCount = 8;
            for (uint32_t ci_i = 0; ci_i < prci.colorAttachmentCount; ci_i++)
                pr_col_fmts[ci_i] = (VkFormat)uvk_rd_u32(&rd);
            prci.pColorAttachmentFormats = prci.colorAttachmentCount ? pr_col_fmts : NULL;
            prci.depthAttachmentFormat = (VkFormat)uvk_rd_u32(&rd);
            prci.stencilAttachmentFormat = (VkFormat)uvk_rd_u32(&rd);
            has_prci = 1;
        }

        /* Vortek-style rasterizer/blend/viewport sanitization on GPUs missing optional desktop features */
        if (!g_vk.features.multiViewport) {
            uint32_t max_vp = g_vk.props.limits.maxViewports ? g_vk.props.limits.maxViewports : 1U;
            if (vp.viewportCount > max_vp) vp.viewportCount = max_vp;
            if (vp.scissorCount > max_vp) vp.scissorCount = max_vp;
        }
        if (!g_vk.features.depthClamp) rs.depthClampEnable = VK_FALSE;
        if (!g_vk.features.fillModeNonSolid) rs.polygonMode = VK_POLYGON_MODE_FILL;
        if (!g_vk.features.logicOp) cb.logicOpEnable = VK_FALSE;
        VkPipelineColorBlendAttachmentState cb_atts_san[16];
        if (!g_vk.features.dualSrcBlend && cb.attachmentCount > 0 && cb.attachmentCount <= 16U && cb.pAttachments) {
            int need_bf_san = 0;
            for (uint32_t ci = 0; ci < cb.attachmentCount; ci++) {
                const VkPipelineColorBlendAttachmentState *a = &cb.pAttachments[ci];
                if (a->srcColorBlendFactor >= VK_BLEND_FACTOR_SRC1_COLOR ||
                    a->dstColorBlendFactor >= VK_BLEND_FACTOR_SRC1_COLOR ||
                    a->srcAlphaBlendFactor >= VK_BLEND_FACTOR_SRC1_COLOR ||
                    a->dstAlphaBlendFactor >= VK_BLEND_FACTOR_SRC1_COLOR) {
                    need_bf_san = 1;
                    break;
                }
            }
            if (need_bf_san) {
                memcpy(cb_atts_san, cb.pAttachments, (size_t)cb.attachmentCount * sizeof(cb_atts_san[0]));
                for (uint32_t ci = 0; ci < cb.attachmentCount; ci++) {
                    VkBlendFactor *fs[4] = {
                        &cb_atts_san[ci].srcColorBlendFactor,
                        &cb_atts_san[ci].dstColorBlendFactor,
                        &cb_atts_san[ci].srcAlphaBlendFactor,
                        &cb_atts_san[ci].dstAlphaBlendFactor,
                    };
                    for (int k = 0; k < 4; k++) {
                        if (*fs[k] == VK_BLEND_FACTOR_SRC1_COLOR) *fs[k] = VK_BLEND_FACTOR_SRC_COLOR;
                        else if (*fs[k] == VK_BLEND_FACTOR_ONE_MINUS_SRC1_COLOR) *fs[k] = VK_BLEND_FACTOR_ONE_MINUS_SRC_COLOR;
                        else if (*fs[k] == VK_BLEND_FACTOR_SRC1_ALPHA) *fs[k] = VK_BLEND_FACTOR_SRC_ALPHA;
                        else if (*fs[k] == VK_BLEND_FACTOR_ONE_MINUS_SRC1_ALPHA) *fs[k] = VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
                    }
                }
                cb.pAttachments = cb_atts_san;
            }
        }

        if (!rd.err) {
            VkGraphicsPipelineCreateInfo gci = {0};
            gci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
            gci.flags = flags;
            gci.stageCount = stage_cnt;
            gci.pStages = stages;
            if (pmask & (1U << 0)) gci.pVertexInputState = &vi;
            if (pmask & (1U << 1)) gci.pInputAssemblyState = &ia;
            if (pmask & (1U << 2)) gci.pTessellationState = &ts;
            if (pmask & (1U << 3)) gci.pViewportState = &vp;
            if (pmask & (1U << 4)) gci.pRasterizationState = &rs;
            if (pmask & (1U << 5)) gci.pMultisampleState = &ms;
            if (pmask & (1U << 6)) gci.pDepthStencilState = &ds;
            if (pmask & (1U << 7)) gci.pColorBlendState = &cb;
            if (pmask & (1U << 8)) gci.pDynamicState = &dyn;
            gci.layout = (VkPipelineLayout)tab_get(&d->pipe_layouts, layout_id);
            gci.renderPass = (VkRenderPass)tab_get(&d->render_passes, rp_id);
            gci.subpass = subpass;
            if (rp_id == 0 && has_prci) {
                if (d->has_native_dynr) {
                    gci.pNext = &prci;
                } else {
                    uvk_dynr_rp_key_t key;
                    memset(&key, 0, sizeof(key));
                    key.color_cnt = prci.colorAttachmentCount;
                    key.view_mask = prci.viewMask;
                    key.samples = (pmask & (1U << 5)) ? (uint32_t)ms.rasterizationSamples : VK_SAMPLE_COUNT_1_BIT;
                    for (uint32_t ci_i = 0; ci_i < prci.colorAttachmentCount && ci_i < 8; ci_i++) {
                        key.color_fmts[ci_i] = pr_col_fmts[ci_i];
                        key.color_load[ci_i] = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
                        key.color_store[ci_i] = VK_ATTACHMENT_STORE_OP_STORE;
                        key.color_lay[ci_i] = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
                    }
                    if (prci.depthAttachmentFormat != VK_FORMAT_UNDEFINED ||
                        prci.stencilAttachmentFormat != VK_FORMAT_UNDEFINED) {
                        key.ds_fmt = prci.depthAttachmentFormat != VK_FORMAT_UNDEFINED
                                     ? prci.depthAttachmentFormat : prci.stencilAttachmentFormat;
                        key.d_load = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
                        key.d_store = VK_ATTACHMENT_STORE_OP_STORE;
                        key.s_load = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
                        key.s_store = VK_ATTACHMENT_STORE_OP_STORE;
                        key.ds_lay = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;
                    }
                    gci.renderPass = dynr_get_rp_locked(d, &key);
                    gci.subpass = 0;
                }
            }
            gci.basePipelineHandle = (VkPipeline)tab_get(&d->pipelines, base_id);
            gci.basePipelineIndex = base_idx;

            VkPipeline pipe = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateGraphicsPipelines(
                d->dev, (VkPipelineCache)tab_get(&d->pipe_caches, cache_id), 1, &gci, NULL, &pipe);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->pipelines, (uint64_t)pipe);
        }
        for (uint32_t i = 0; i < stage_cnt; i++) free_stage_alloc(&sallocs[i]);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_CREATE_COMPUTE_PIPE: {
        (void)uvk_rd_u32(&rd);
        uint32_t cache_id = uvk_rd_u32(&rd), flags = uvk_rd_u32(&rd);
        uint32_t layout_id = uvk_rd_u32(&rd), base_id = uvk_rd_u32(&rd);
        int32_t  base_idx = uvk_rd_i32(&rd);
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };

        VkPipelineShaderStageCreateInfo st;
        uvk_stage_alloc_t salloc;
        if (!rd.err && read_shader_stage(&rd, d, &st, &salloc) == 0) {
            VkComputePipelineCreateInfo cci = {0};
            cci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
            cci.flags = flags;
            cci.stage = st;
            cci.layout = (VkPipelineLayout)tab_get(&d->pipe_layouts, layout_id);
            cci.basePipelineHandle = (VkPipeline)tab_get(&d->pipelines, base_id);
            cci.basePipelineIndex = base_idx;
            VkPipeline pipe = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateComputePipelines(
                d->dev, (VkPipelineCache)tab_get(&d->pipe_caches, cache_id), 1, &cci, NULL, &pipe);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->pipelines, (uint64_t)pipe);
        }
        free_stage_alloc(&salloc);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_PIPELINE: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkPipeline p = (VkPipeline)tab_take(&d->pipelines, req.obj_id);
            if (p) d->fn.vkDestroyPipeline(d->dev, p, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_DESC_POOL: {
        (void)uvk_rd_u32(&rd);
        uint32_t fl = uvk_rd_u32(&rd), max_sets = uvk_rd_u32(&rd), psc = uvk_rd_u32(&rd);
        const VkDescriptorPoolSize *ps = psc ? (const VkDescriptorPoolSize *)uvk_rd_ptr(&rd, (size_t)psc * sizeof(VkDescriptorPoolSize)) : NULL;
        uvk_id_rep_t rep = { VK_ERROR_UNKNOWN, 0 };
        if (!rd.err) {
            VkDescriptorPoolCreateInfo ci = {0};
            ci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
            ci.flags = fl;
            ci.maxSets = max_sets;
            ci.poolSizeCount = psc;
            ci.pPoolSizes = ps;
            VkDescriptorPool dp = VK_NULL_HANDLE;
            rep.vk_res = d->fn.vkCreateDescriptorPool(d->dev, &ci, NULL, &dp);
            if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->desc_pools, (uint64_t)dp);
        }
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_DESC_POOL: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkDescriptorPool dp = (VkDescriptorPool)tab_take(&d->desc_pools, req.obj_id);
            if (dp) d->fn.vkDestroyDescriptorPool(d->dev, dp, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_RESET_DESC_POOL: {
        (void)uvk_rd_u32(&rd);
        uint32_t pid = uvk_rd_u32(&rd), fl = uvk_rd_u32(&rd);
        VkDescriptorPool dp = (VkDescriptorPool)tab_get(&d->desc_pools, pid);
        VkResult vr = dp ? d->fn.vkResetDescriptorPool(d->dev, dp, fl) : VK_ERROR_UNKNOWN;
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_ALLOC_DESC_SETS: {
        (void)uvk_rd_u32(&rd);
        uint32_t pid = uvk_rd_u32(&rd), cnt = uvk_rd_u32(&rd);
        uvk_wr_t wr;
        uvk_wr_init(&wr, 8 + (size_t)cnt * 4U);
        if (rd.err || cnt == 0 || cnt > 256) {
            uvk_wr_i32(&wr, VK_ERROR_UNKNOWN); uvk_wr_u32(&wr, 0);
        } else {
            VkDescriptorSetLayout lays[256];
            VkDescriptorSet sets[256];
            for (uint32_t i = 0; i < cnt; i++) lays[i] = (VkDescriptorSetLayout)tab_get(&d->ds_layouts, uvk_rd_u32(&rd));
            VkDescriptorSetAllocateInfo ai = {0};
            ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
            ai.descriptorPool = (VkDescriptorPool)tab_get(&d->desc_pools, pid);
            ai.descriptorSetCount = cnt;
            ai.pSetLayouts = lays;
            VkResult vr = (!rd.err && ai.descriptorPool) ? d->fn.vkAllocateDescriptorSets(d->dev, &ai, sets) : VK_ERROR_UNKNOWN;
            uvk_wr_i32(&wr, vr);
            if (vr == VK_SUCCESS) {
                uvk_wr_u32(&wr, cnt);
                for (uint32_t i = 0; i < cnt; i++) uvk_wr_u32(&wr, tab_add(&d->desc_sets, (uint64_t)sets[i]));
            } else {
                uvk_wr_u32(&wr, 0);
            }
        }
        pthread_mutex_unlock(&d->mtx);
        ugpu_host_reply(r, 0, wr.buf, (uint32_t)wr.len, NULL, 0);
        uvk_wr_free(&wr);
        return 0;
    }

    case UGPU_OP_VK_FREE_DESC_SETS: {
        (void)uvk_rd_u32(&rd);
        uint32_t pid = uvk_rd_u32(&rd), cnt = uvk_rd_u32(&rd);
        if (rd.err || cnt == 0 || cnt > 256) VK_DONE_RES(VK_ERROR_UNKNOWN);
        VkDescriptorSet sets[256];
        for (uint32_t i = 0; i < cnt; i++) sets[i] = (VkDescriptorSet)tab_take(&d->desc_sets, uvk_rd_u32(&rd));
        VkDescriptorPool dp = (VkDescriptorPool)tab_get(&d->desc_pools, pid);
        VkResult vr = (!rd.err && dp) ? d->fn.vkFreeDescriptorSets(d->dev, dp, cnt, sets) : VK_ERROR_UNKNOWN;
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_UPDATE_DESC_SETS: {
        (void)uvk_rd_u32(&rd);
        uint32_t wc = uvk_rd_u32(&rd), cc = uvk_rd_u32(&rd);
        if (rd.err || wc > 1024 || cc > 1024) VK_DONE_EMPTY();
        VkWriteDescriptorSet *ws = wc ? (VkWriteDescriptorSet *)calloc(wc, sizeof(*ws)) : NULL;
        VkCopyDescriptorSet *cs = cc ? (VkCopyDescriptorSet *)calloc(cc, sizeof(*cs)) : NULL;
        void **aux = wc ? (void **)calloc(wc, sizeof(void *)) : NULL;

        for (uint32_t i = 0; i < wc && !rd.err; i++) {
            ws[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
            ws[i].dstSet = (VkDescriptorSet)tab_get(&d->desc_sets, uvk_rd_u32(&rd));
            ws[i].dstBinding = uvk_rd_u32(&rd);
            ws[i].dstArrayElement = uvk_rd_u32(&rd);
            ws[i].descriptorCount = uvk_rd_u32(&rd);
            ws[i].descriptorType = (VkDescriptorType)uvk_rd_u32(&rd);
            uint32_t kind = uvk_rd_u32(&rd);
            uint32_t dc = ws[i].descriptorCount;
            if (rd.err || dc > 4096) { rd.err = 1; break; }
            if (kind == 1 && dc > 0) {
                VkDescriptorImageInfo *ii = (VkDescriptorImageInfo *)calloc(dc, sizeof(*ii));
                for (uint32_t j = 0; j < dc; j++) {
                    ii[j].sampler = (VkSampler)tab_get(&d->samplers, uvk_rd_u32(&rd));
                    uint32_t ivid = uvk_rd_u32(&rd);
                    ii[j].imageView = (VkImageView)tab_get(&d->img_views, ivid);
                    if (ws[i].descriptorType == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE && ivid)
                        mark_iv_shader_bound_locked(d, ivid);
                    ii[j].imageLayout = vk_xlat_layout((VkImageLayout)uvk_rd_u32(&rd));
                    if (!g_vk.has_native_rob2) {
                        VkDescriptorType dt = ws[i].descriptorType;
                        if ((dt == VK_DESCRIPTOR_TYPE_SAMPLER || dt == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) &&
                            ii[j].sampler == VK_NULL_HANDLE) {
                            ensure_null_desc_resources_locked(d);
                            if (d->null_sampler) ii[j].sampler = d->null_sampler;
                        }
                        if ((dt == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER ||
                             dt == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE ||
                             dt == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE ||
                             dt == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT) &&
                            ii[j].imageView == VK_NULL_HANDLE) {
                            ensure_null_desc_resources_locked(d);
                            if (d->null_img_view) {
                                ii[j].imageView = d->null_img_view;
                                ii[j].imageLayout = VK_IMAGE_LAYOUT_GENERAL;
                            }
                        }
                    }
                }
                ws[i].pImageInfo = ii;
                aux[i] = ii;
            } else if (kind == 2 && dc > 0) {
                VkDescriptorBufferInfo *bi = (VkDescriptorBufferInfo *)calloc(dc, sizeof(*bi));
                for (uint32_t j = 0; j < dc; j++) {
                    uint32_t bid = uvk_rd_u32(&rd);
                    bi[j].buffer = (VkBuffer)tab_get(&d->buffers, bid);
                    if (bid && (ws[i].descriptorType == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
                                ws[i].descriptorType == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER_DYNAMIC))
                        mark_buf_shader_bound_locked(d, bid);
                    (void)uvk_rd_u32(&rd);
                    bi[j].offset = uvk_rd_u64(&rd);
                    bi[j].range = uvk_rd_u64(&rd);
                    if (!g_vk.has_native_rob2 && bi[j].buffer == VK_NULL_HANDLE) {
                        ensure_null_desc_resources_locked(d);
                        if (d->null_buf) {
                            bi[j].buffer = d->null_buf;
                            bi[j].offset = 0;
                            bi[j].range = 256;
                        }
                    }
                }
                ws[i].pBufferInfo = bi;
                aux[i] = bi;
            } else if (kind == 3 && dc > 0) {
                VkBufferView *bvs = (VkBufferView *)calloc(dc, sizeof(*bvs));
                for (uint32_t j = 0; j < dc; j++) {
                    uint32_t bvid = uvk_rd_u32(&rd);
                    bvs[j] = (VkBufferView)tab_get(&d->buf_views, bvid);
                    if (ws[i].descriptorType == VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER &&
                        bvid && bvid < d->bv_buf_cap)
                        mark_buf_shader_bound_locked(d, d->bv_bufs[bvid]);
                    if (!g_vk.has_native_rob2 && bvs[j] == VK_NULL_HANDLE) {
                        ensure_null_desc_resources_locked(d);
                        if (d->null_buf_view) bvs[j] = d->null_buf_view;
                    }
                }
                ws[i].pTexelBufferView = bvs;
                aux[i] = bvs;
            }
        }
        for (uint32_t i = 0; i < cc && !rd.err; i++) {
            cs[i].sType = VK_STRUCTURE_TYPE_COPY_DESCRIPTOR_SET;
            cs[i].srcSet = (VkDescriptorSet)tab_get(&d->desc_sets, uvk_rd_u32(&rd));
            cs[i].srcBinding = uvk_rd_u32(&rd);
            cs[i].srcArrayElement = uvk_rd_u32(&rd);
            cs[i].dstSet = (VkDescriptorSet)tab_get(&d->desc_sets, uvk_rd_u32(&rd));
            cs[i].dstBinding = uvk_rd_u32(&rd);
            cs[i].dstArrayElement = uvk_rd_u32(&rd);
            cs[i].descriptorCount = uvk_rd_u32(&rd);
        }
        if (!rd.err && d->fn.vkUpdateDescriptorSets) {
            d->fn.vkUpdateDescriptorSets(d->dev, wc, ws, cc, cs);
        }
        for (uint32_t i = 0; i < wc && aux; i++) free(aux[i]);
        free(aux); free(ws); free(cs);
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_QUERY_POOL: {
        (void)uvk_rd_u32(&rd);
        VkQueryPoolCreateInfo ci = {0};
        ci.sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO;
        ci.flags = uvk_rd_u32(&rd);
        ci.queryType = (VkQueryType)uvk_rd_u32(&rd);
        ci.queryCount = uvk_rd_u32(&rd);
        ci.pipelineStatistics = uvk_rd_u32(&rd);
        VkQueryPool qp = VK_NULL_HANDLE;
        uvk_id_rep_t rep = { !rd.err ? d->fn.vkCreateQueryPool(d->dev, &ci, NULL, &qp) : VK_ERROR_UNKNOWN, 0 };
        if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->query_pools, (uint64_t)qp);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_QUERY_POOL: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            VkQueryPool qp = (VkQueryPool)tab_take(&d->query_pools, req.obj_id);
            if (qp) d->fn.vkDestroyQueryPool(d->dev, qp, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_GET_QUERY_POOL_RESULTS: {
        (void)uvk_rd_u32(&rd);
        uint32_t qpid = uvk_rd_u32(&rd), fq = uvk_rd_u32(&rd), qc = uvk_rd_u32(&rd), fl = uvk_rd_u32(&rd);
        (void)uvk_rd_u32(&rd);
        uint64_t dsz = uvk_rd_u64(&rd), stride = uvk_rd_u64(&rd);
        uvk_wr_t wr;
        uvk_wr_init(&wr, 64);
        VkQueryPool qp = (VkQueryPool)tab_get(&d->query_pools, qpid);
        if (rd.err || !qp || dsz > r->h2c_cap - 32U) {
            uvk_wr_i32(&wr, VK_ERROR_UNKNOWN); uvk_wr_u32(&wr, 0);
        } else {
            void *buf = malloc((size_t)dsz ? (size_t)dsz : 1);
            VkResult vr = buf ? d->fn.vkGetQueryPoolResults(d->dev, qp, fq, qc, (size_t)dsz, buf, stride, fl)
                              : VK_ERROR_OUT_OF_HOST_MEMORY;
            uvk_wr_i32(&wr, vr);
            if (buf && (vr == VK_SUCCESS || vr == VK_NOT_READY)) {
                uvk_wr_u32(&wr, (uint32_t)dsz);
                uvk_wr_bytes(&wr, buf, (size_t)dsz);
            } else {
                uvk_wr_u32(&wr, 0);
            }
            free(buf);
        }
        pthread_mutex_unlock(&d->mtx);
        ugpu_host_reply(r, 0, wr.buf, (uint32_t)wr.len, NULL, 0);
        uvk_wr_free(&wr);
        return 0;
    }

    case UGPU_OP_VK_RESET_QUERY_POOL_HOST: {
        (void)uvk_rd_u32(&rd);
        uint32_t qpid = uvk_rd_u32(&rd), fq = uvk_rd_u32(&rd), qc = uvk_rd_u32(&rd);
        VkQueryPool qp = (VkQueryPool)tab_get(&d->query_pools, qpid);
        if (!rd.err && qp && d->fn.vkResetQueryPool) {
            d->fn.vkResetQueryPool(d->dev, qp, fq, qc);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_CREATE_CMD_POOL: {
        (void)uvk_rd_u32(&rd);
        VkCommandPoolCreateInfo ci = {0};
        ci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
        ci.flags = uvk_rd_u32(&rd) | VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
        ci.queueFamilyIndex = uvk_rd_u32(&rd);
        VkCommandPool cp = VK_NULL_HANDLE;
        uvk_id_rep_t rep = { !rd.err ? d->fn.vkCreateCommandPool(d->dev, &ci, NULL, &cp) : VK_ERROR_UNKNOWN, 0 };
        if (rep.vk_res == VK_SUCCESS) rep.obj_id = tab_add(&d->cmd_pools, (uint64_t)cp);
        VK_DONE_REP(&rep, sizeof(rep));
    }

    case UGPU_OP_VK_DESTROY_CMD_POOL: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            cb_meta_clear_pool_locked(d, req.obj_id);
            if (d->bcn) uvk_bcn_release_cmd_pool(d->bcn, req.obj_id);
            VkCommandPool cp = (VkCommandPool)tab_take(&d->cmd_pools, req.obj_id);
            if (cp) d->fn.vkDestroyCommandPool(d->dev, cp, NULL);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_RESET_CMD_POOL: {
        (void)uvk_rd_u32(&rd);
        uint32_t cpid = uvk_rd_u32(&rd), fl = uvk_rd_u32(&rd);
        cb_meta_clear_pool_locked(d, cpid);
        if (d->bcn) uvk_bcn_release_cmd_pool(d->bcn, cpid);
        VkCommandPool cp = (VkCommandPool)tab_get(&d->cmd_pools, cpid);
        VkResult vr = cp ? d->fn.vkResetCommandPool(d->dev, cp, fl) : VK_ERROR_UNKNOWN;
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_ALLOC_CMD_BUFS: {
        (void)uvk_rd_u32(&rd);
        uint32_t cpid = uvk_rd_u32(&rd), lvl = uvk_rd_u32(&rd), cnt = uvk_rd_u32(&rd);
        uvk_wr_t wr;
        uvk_wr_init(&wr, 8 + (size_t)cnt * 4U);
        VkCommandPool cp = (VkCommandPool)tab_get(&d->cmd_pools, cpid);
        if (rd.err || !cp || cnt == 0 || cnt > 256) {
            uvk_wr_i32(&wr, VK_ERROR_UNKNOWN); uvk_wr_u32(&wr, 0);
        } else {
            VkCommandBuffer cbs[256];
            VkCommandBufferAllocateInfo ai = {0};
            ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
            ai.commandPool = cp;
            ai.level = (VkCommandBufferLevel)lvl;
            ai.commandBufferCount = cnt;
            VkResult vr = d->fn.vkAllocateCommandBuffers(d->dev, &ai, cbs);
            uvk_wr_i32(&wr, vr);
            if (vr == VK_SUCCESS) {
                uvk_wr_u32(&wr, cnt);
                for (uint32_t i = 0; i < cnt; i++) {
                    uint32_t cid = tab_add(&d->cmd_bufs, (uint64_t)(uintptr_t)cbs[i]);
                    if (cid) {
                        while (cid >= d->cb_pool_ids.cap) (void)tab_add(&d->cb_pool_ids, 1ULL);
                        d->cb_pool_ids.items[cid] = (uint64_t)cpid;
                    }
                    uvk_wr_u32(&wr, cid);
                }
            } else {
                uvk_wr_u32(&wr, 0);
            }
        }
        pthread_mutex_unlock(&d->mtx);
        ugpu_host_reply(r, 0, wr.buf, (uint32_t)wr.len, NULL, 0);
        uvk_wr_free(&wr);
        return 0;
    }

    case UGPU_OP_VK_FREE_CMD_BUFS: {
        (void)uvk_rd_u32(&rd);
        uint32_t cpid = uvk_rd_u32(&rd), cnt = uvk_rd_u32(&rd);
        VkCommandPool cp = (VkCommandPool)tab_get(&d->cmd_pools, cpid);
        if (!rd.err && cp && cnt > 0 && cnt <= 256) {
            VkCommandBuffer cbs[256];
            uint32_t n = 0;
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t cid = uvk_rd_u32(&rd);
                cb_meta_clear_locked(d, cid);
                if (d->bcn) uvk_bcn_release_cb(d->bcn, cid);
                VkCommandBuffer cb = (VkCommandBuffer)(uintptr_t)tab_take(&d->cmd_bufs, cid);
                if (cid && cid < d->cb_pool_ids.cap) d->cb_pool_ids.items[cid] = 0;
                if (cb) cbs[n++] = cb;
            }
            if (n > 0) d->fn.vkFreeCommandBuffers(d->dev, cp, n, cbs);
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_RESET_CMD_BUF: {
        (void)uvk_rd_u32(&rd);
        uint32_t cbid = uvk_rd_u32(&rd), fl = uvk_rd_u32(&rd);
        cb_meta_clear_locked(d, cbid);
        if (d->bcn) uvk_bcn_release_cb(d->bcn, cbid);
        VkCommandBuffer cb = (VkCommandBuffer)(uintptr_t)tab_get(&d->cmd_bufs, cbid);
        VkResult vr = cb ? d->fn.vkResetCommandBuffer(cb, fl) : VK_ERROR_UNKNOWN;
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_RECORD_CMD_BUF: {
        uvk_record_hdr_t rh;
        if (uvk_rd_bytes(&rd, &rh, sizeof(rh)) != 0) VK_DONE_RES(VK_ERROR_UNKNOWN);
        VkCommandBuffer cb = (VkCommandBuffer)(uintptr_t)tab_get(&d->cmd_bufs, rh.cb_id);
        if (!cb) VK_DONE_RES(VK_ERROR_UNKNOWN);
        if (d->bcn) uvk_bcn_release_cb(d->bcn, rh.cb_id);
        uint32_t cpid = (uint32_t)tab_get(&d->cb_pool_ids, rh.cb_id);

        VkCommandBufferInheritanceInfo inh = {0};
        inh.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_INHERITANCE_INFO;
        if (rh.has_inherit) {
            inh.renderPass = (VkRenderPass)tab_get(&d->render_passes, rh.inh_rp_id);
            inh.subpass = rh.inh_subpass;
            inh.framebuffer = (VkFramebuffer)tab_get(&d->framebuffers, rh.inh_fb_id);
            inh.occlusionQueryEnable = rh.inh_occ_en;
            inh.queryFlags = rh.inh_query_flags;
            inh.pipelineStatistics = rh.inh_pipe_stats;
        }
        VkCommandBufferBeginInfo bi = {0};
        bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi.flags = rh.begin_flags;
        bi.pInheritanceInfo = rh.has_inherit ? &inh : NULL;

        VkResult vr = d->fn.vkBeginCommandBuffer(cb, &bi);
        if (vr == VK_SUCCESS) {
            vr = replay_cmd_stream_locked(d, cb, rh.cb_id, cpid, &rd);
            VkResult er = d->fn.vkEndCommandBuffer(cb);
            if (vr == VK_SUCCESS) vr = er;
        }
        VK_DONE_RES(vr);
    }

    case UGPU_OP_VK_CREATE_SWAPCHAIN: {
        uvk_create_swapchain_req_t req;
        uvk_create_swapchain_rep_t rep;
        memset(&rep, 0, sizeof(rep));
        rep.vk_res = VK_ERROR_INITIALIZATION_FAILED;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) != 0 || !d->internal_pool) {
            VK_DONE_REP(&rep, sizeof(rep));
        }

        uint32_t w = req.width ? req.width : 1U;
        uint32_t h = req.height ? req.height : 1U;
        if (w > 8192) w = 8192;
        if (h > 8192) h = 8192;
        uint32_t cnt = req.image_count;
        if (cnt < 2) cnt = 2;
        if (cnt > UGPU_VK_MAX_SWAP_IMAGES) cnt = UGPU_VK_MAX_SWAP_IMAGES;
        uint32_t bsz = w * h * 4U;

        uvk_swapchain_rec_t *sc = (uvk_swapchain_rec_t *)calloc(1, sizeof(*sc));
        if (!sc) {
            rep.vk_res = VK_ERROR_OUT_OF_HOST_MEMORY;
            VK_DONE_REP(&rep, sizeof(rep));
        }
        sc->width = w;
        sc->height = h;
        sc->format = (VkFormat)req.format;
        sc->buf_size = bsz;
        sc->image_count = cnt;
        sc->vkdev = d->dev;
        sc->fn_wait_fences = d->fn.vkWaitForFences;
        sc->fn_inv_mem = d->fn.vkInvalidateMappedMemoryRanges;
        pthread_mutex_init(&sc->copy_mtx, NULL);
        pthread_cond_init(&sc->copy_cv, NULL);
        sc->copy_sync_init = 1;
        for (uint32_t i = 0; i < UGPU_VK_MAX_SWAP_IMAGES; i++) {
            sc->slots[i].memfd = -1;
            sc->slots[i].ready_efd = -1;
        }

        int ok = 1;
        uint32_t sc_vfc = 0;
        VkFormat sc_vfmts[16];
        if (rd.pos + 4 <= rd.len) {
            uint32_t n = uvk_rd_u32(&rd);
            if (n > 0 && n <= 16 && uvk_rd_bytes(&rd, sc_vfmts, (size_t)n * sizeof(VkFormat)) == 0) {
                sc_vfc = n;
            }
        }
        for (uint32_t i = 0; i < cnt && ok; i++) {
            uvk_swap_slot_t *sl = &sc->slots[i];

            /* 1. Native OPTIMAL VkImage on Host GPU */
            VkImageFormatListCreateInfo sc_flci = {0};
            VkImageCreateInfo ici = {0};
            ici.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
            if (req.flags & VK_SWAPCHAIN_CREATE_MUTABLE_FORMAT_BIT_KHR) {
                ici.flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
                if (sc_vfc > 0) {
                    sc_flci.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO;
                    sc_flci.viewFormatCount = sc_vfc;
                    sc_flci.pViewFormats = sc_vfmts;
                    ici.pNext = &sc_flci;
                }
            }
            ici.imageType = VK_IMAGE_TYPE_2D;
            ici.format = sc->format;
            ici.extent.width = w;
            ici.extent.height = h;
            ici.extent.depth = 1;
            ici.mipLevels = 1;
            ici.arrayLayers = 1;
            ici.samples = VK_SAMPLE_COUNT_1_BIT;
            ici.tiling = VK_IMAGE_TILING_OPTIMAL;
            ici.usage = req.image_usage | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
            ici.sharingMode = (VkSharingMode)req.sharing_mode;
            ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
            if (d->fn.vkCreateImage(d->dev, &ici, NULL, &sl->image) != VK_SUCCESS) { ok = 0; break; }

            VkMemoryRequirements mreq = {0};
            d->fn.vkGetImageMemoryRequirements(d->dev, sl->image, &mreq);
            uint32_t imt = find_mem_type(mreq.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
                                         VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
            if (imt == UINT32_MAX) imt = find_mem_type(mreq.memoryTypeBits, 0, 0);
            VkMemoryAllocateInfo imai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, mreq.size, imt };
            if (imt == UINT32_MAX || d->fn.vkAllocateMemory(d->dev, &imai, NULL, &sl->image_mem) != VK_SUCCESS ||
                d->fn.vkBindImageMemory(d->dev, sl->image, sl->image_mem, 0) != VK_SUCCESS) {
                ok = 0; break;
            }
            sl->image_id = tab_add(&d->images, (uint64_t)sl->image);
            if (sl->image_id == 0) { ok = 0; break; }
            set_img_meta_locked(d, sl->image_id, sc->width, sc->height, 1U, VK_SAMPLE_COUNT_1_BIT, sc->format);

            /* 2. Linear staging buffer preferring HOST_CACHED for fast CPU readback */
            VkBufferCreateInfo bci = {0};
            bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
            bci.size = bsz;
            bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
            bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
            if (d->fn.vkCreateBuffer(d->dev, &bci, NULL, &sl->staging_buf) != VK_SUCCESS) { ok = 0; break; }

            VkMemoryRequirements breq = {0};
            d->fn.vkGetBufferMemoryRequirements(d->dev, sl->staging_buf, &breq);
            uint32_t smt = find_mem_type(breq.memoryTypeBits,
                                         VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT,
                                         VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
            if (smt == UINT32_MAX) {
                smt = find_mem_type(breq.memoryTypeBits,
                                    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT,
                                    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
            }
            if (smt == UINT32_MAX) { ok = 0; break; }
            sl->staging_coherent = !!(g_vk.mem_props.memoryTypes[smt].propertyFlags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
            VkMemoryAllocateInfo smai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, breq.size, smt };
            if (d->fn.vkAllocateMemory(d->dev, &smai, NULL, &sl->staging_mem) != VK_SUCCESS ||
                d->fn.vkBindBufferMemory(d->dev, sl->staging_buf, sl->staging_mem, 0) != VK_SUCCESS ||
                d->fn.vkMapMemory(d->dev, sl->staging_mem, 0, VK_WHOLE_SIZE, 0, &sl->staging_ptr) != VK_SUCCESS) {
                ok = 0; break;
            }

            /* 3. Shared memfd + persistent EFD_SEMAPHORE exported ONCE to Guest WSI */
            sl->memfd = ugpu_create_memfd("uproot_vk_swap", bsz);
            if (sl->memfd < 0) { ok = 0; break; }
            sl->memfd_map = mmap(NULL, bsz, PROT_READ | PROT_WRITE, MAP_SHARED, sl->memfd, 0);
            if (sl->memfd_map == MAP_FAILED) { sl->memfd_map = NULL; ok = 0; break; }
            sl->ready_efd = eventfd(0, EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC);
            if (sl->ready_efd < 0) { ok = 0; break; }

            /* 4. Pre-recorded present copy command buffer + fence */
            VkCommandBufferAllocateInfo cbai = {0};
            cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
            cbai.commandPool = d->internal_pool;
            cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
            cbai.commandBufferCount = 1;
            if (d->fn.vkAllocateCommandBuffers(d->dev, &cbai, &sl->copy_cb) != VK_SUCCESS) { ok = 0; break; }

            VkCommandBufferBeginInfo cbbi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, 0, NULL };
            if (d->fn.vkBeginCommandBuffer(sl->copy_cb, &cbbi) != VK_SUCCESS) { ok = 0; break; }
            VkBufferImageCopy bic = {0};
            bic.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
            bic.imageSubresource.layerCount = 1;
            bic.imageExtent.width = w;
            bic.imageExtent.height = h;
            bic.imageExtent.depth = 1;
            d->fn.vkCmdCopyImageToBuffer(sl->copy_cb, sl->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                         sl->staging_buf, 1, &bic);
            VkBufferMemoryBarrier bmb = {0};
            bmb.sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER;
            bmb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
            bmb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
            bmb.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
            bmb.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
            bmb.buffer = sl->staging_buf;
            bmb.offset = 0;
            bmb.size = bsz;
            d->fn.vkCmdPipelineBarrier(sl->copy_cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                                       0, 0, NULL, 1, &bmb, 0, NULL);
            if (d->fn.vkEndCommandBuffer(sl->copy_cb) != VK_SUCCESS) { ok = 0; break; }

            VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
            if (d->fn.vkCreateFence(d->dev, &fci, NULL, &sl->fence) != VK_SUCCESS) { ok = 0; break; }
        }

        if (!ok) {
            destroy_swapchain_rec_locked(d, sc);
            rep.vk_res = VK_ERROR_OUT_OF_DEVICE_MEMORY;
            VK_DONE_REP(&rep, sizeof(rep));
        }

        uint32_t scid = tab_add(&d->swapchains, (uint64_t)(uintptr_t)sc);
        if (scid == 0) {
            destroy_swapchain_rec_locked(d, sc);
            rep.vk_res = VK_ERROR_OUT_OF_HOST_MEMORY;
            VK_DONE_REP(&rep, sizeof(rep));
        }

        int send_fds[UGPU_VK_MAX_SWAP_IMAGES * 2];
        for (uint32_t i = 0; i < UGPU_VK_MAX_SWAP_IMAGES * 2; i++) send_fds[i] = -1;
        rep.vk_res = VK_SUCCESS;
        rep.swapchain_id = scid;
        rep.image_count = cnt;
        rep.stride = w;
        rep.buf_size = bsz;
        rep.wsi_fmt = UGPU_FMT_BGRA8888;
        int dup_ok = 1;
        for (uint32_t i = 0; i < cnt; i++) {
            rep.image_ids[i] = sc->slots[i].image_id;
            send_fds[i] = dup(sc->slots[i].memfd);
            send_fds[cnt + i] = dup(sc->slots[i].ready_efd);
            if (send_fds[i] < 0 || send_fds[cnt + i] < 0) dup_ok = 0;
        }
        if (!dup_ok) {
            for (uint32_t i = 0; i < cnt * 2U; i++) {
                if (send_fds[i] >= 0) close(send_fds[i]);
            }
            (void)tab_take(&d->swapchains, scid);
            destroy_swapchain_rec_locked(d, sc);
            rep.vk_res = VK_ERROR_OUT_OF_HOST_MEMORY;
            rep.swapchain_id = 0;
            VK_DONE_REP(&rep, sizeof(rep));
        }
        pthread_mutex_unlock(&d->mtx);
        ugpu_host_reply(r, 0, &rep, sizeof(rep), send_fds, (int)(cnt * 2U));
        for (uint32_t i = 0; i < cnt * 2U; i++) {
            if (send_fds[i] >= 0) close(send_fds[i]);
        }
        return 0;
    }

    case UGPU_OP_VK_DESTROY_SWAPCHAIN: {
        uvk_dev_obj_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) == 0) {
            uvk_swapchain_rec_t *sc = (uvk_swapchain_rec_t *)(uintptr_t)tab_take(&d->swapchains, req.obj_id);
            if (sc) {
                if (d->fn.vkDeviceWaitIdle) d->fn.vkDeviceWaitIdle(d->dev);
                destroy_swapchain_rec_locked(d, sc);
            }
        }
        VK_DONE_EMPTY();
    }

    case UGPU_OP_VK_PRESENT_SWAPCHAIN: {
        uvk_present_req_t req;
        if (uvk_rd_bytes(&rd, &req, sizeof(req)) != 0 || req.num_wait_sems > 64) {
            VK_DONE_RES(VK_ERROR_UNKNOWN);
        }
        VkQueue q = find_queue_locked(d, req.queue_id);
        uvk_swapchain_rec_t *sc = (uvk_swapchain_rec_t *)(uintptr_t)tab_get(&d->swapchains, req.swapchain_id);
        if (!q || !sc || req.image_index >= sc->image_count) {
            if (sc && req.image_index < sc->image_count &&
                (req._pad & 2U) && sc->slots[req.image_index].ready_efd >= 0) {
                uint64_t one = 1ULL;
                (void)write(sc->slots[req.image_index].ready_efd, &one, sizeof(one));
            }
            VK_DONE_RES(VK_ERROR_OUT_OF_DATE_KHR);
        }
        uvk_swap_slot_t *sl = &sc->slots[req.image_index];

        VkSemaphore wsems[64];
        VkPipelineStageFlags wstages[64];
        for (uint32_t i = 0; i < req.num_wait_sems; i++) {
            wsems[i] = (VkSemaphore)tab_get(&d->sems, uvk_rd_u32(&rd));
            wstages[i] = VK_PIPELINE_STAGE_TRANSFER_BIT;
        }
        if (rd.err) {
            if ((req._pad & 2U) && sl->ready_efd >= 0) {
                uint64_t one = 1ULL;
                (void)write(sl->ready_efd, &one, sizeof(one));
            }
            VK_DONE_RES(VK_ERROR_UNKNOWN);
        }

        VkDevice vkdev = d->dev;
        PFN_vkResetFences fn_reset = d->fn.vkResetFences;
        PFN_vkQueueSubmit fn_submit = d->fn.vkQueueSubmit;
        PFN_vkWaitForFences fn_wait = d->fn.vkWaitForFences;
        /* All queue ops & DESTROY_SWAPCHAIN serialize on cmd_ring, so release d->mtx before
         * copy_cv wait / vkQueueSubmit so control-ring vkWaitForFences runs lock-free in parallel! */
        pthread_mutex_unlock(&d->mtx);

        if (sc->copy_started) {
            /* Ensure any prior async copy on this slot completed before resetting sl->fence */
            pthread_mutex_lock(&sc->copy_mtx);
            while (sc->slot_inflight[req.image_index]) {
                pthread_cond_wait(&sc->copy_cv, &sc->copy_mtx);
            }
            pthread_mutex_unlock(&sc->copy_mtx);
        }

        fn_reset(vkdev, 1, &sl->fence);
        VkSubmitInfo si = {0};
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.waitSemaphoreCount = req.num_wait_sems;
        si.pWaitSemaphores = req.num_wait_sems ? wsems : NULL;
        si.pWaitDstStageMask = req.num_wait_sems ? wstages : NULL;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &sl->copy_cb;

        VkResult vr = fn_submit(q, 1, &si, sl->fence);
        int want_async = (vr == VK_SUCCESS && (req._pad & 1U) && sc->present_count > 0 &&
                          sc->image_count >= 2 && sl->ready_efd >= 0);
        if (want_async && !sc->copy_started) {
            sc->copy_stop = 0;
            if (pthread_create(&sc->copy_thr, NULL, vk_swap_copy_thread_main, sc) == 0) {
                sc->copy_started = 1;
            }
        }
        if (want_async && sc->copy_started) {
            pthread_mutex_lock(&sc->copy_mtx);
            while (sc->q_count >= UGPU_VK_MAX_SWAP_IMAGES) {
                pthread_cond_wait(&sc->copy_cv, &sc->copy_mtx);
            }
            sc->slot_inflight[req.image_index] = 1;
            sc->q_idx[sc->q_tail] = req.image_index;
            sc->q_tail = (sc->q_tail + 1U) % UGPU_VK_MAX_SWAP_IMAGES;
            sc->q_count++;
            pthread_cond_signal(&sc->copy_cv);
            pthread_mutex_unlock(&sc->copy_mtx);
            sc->present_count++;
            int32_t pres_rep[2] = { (int32_t)vr, 1 };
            if (pkt_flags & UGPU_FLAG_SYNC) {
                ugpu_host_reply(r, 0, pres_rep, sizeof(pres_rep), NULL, 0);
            }
            return 0;
        }

        if (vr == VK_SUCCESS) {
            vr = fn_wait(vkdev, 1, &sl->fence, VK_TRUE, 5000000000ULL);
        }
        if (vr == VK_SUCCESS) {
            vk_swap_copy_slot(sc, req.image_index);
            sc->present_count++;
        }
        /* Async guest callers (req._pad & 2) always wait on ready_efd; signal on fallback/error too! */
        if ((req._pad & 2U) && sl->ready_efd >= 0) {
            uint64_t one = 1ULL;
            (void)write(sl->ready_efd, &one, sizeof(one));
        }
        int32_t pres_rep[2] = { (int32_t)vr, 0 };
        if (pkt_flags & UGPU_FLAG_SYNC) {
            ugpu_host_reply(r, 0, pres_rep, sizeof(pres_rep), NULL, 0);
        }
        return 0;
    }

    case UGPU_OP_VK_ACQUIRE_SIGNAL: {
        (void)uvk_rd_u32(&rd);
        uint32_t qid = uvk_rd_u32(&rd);
        uint32_t sem_id = uvk_rd_u32(&rd);
        uint32_t fence_id = uvk_rd_u32(&rd);
        VkQueue q = qid ? find_queue_locked(d, qid) : (d->num_queues ? d->queues[0] : VK_NULL_HANDLE);
        VkSemaphore sem = (VkSemaphore)tab_get(&d->sems, sem_id);
        VkFence fence = (VkFence)tab_get(&d->fences, fence_id);
        VkResult vr = VK_SUCCESS;
        if (q && (sem || fence) && d->fn.vkQueueSubmit) {
            if (sem) {
                VkSubmitInfo si = {0};
                si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
                si.signalSemaphoreCount = 1;
                si.pSignalSemaphores = &sem;
                vr = d->fn.vkQueueSubmit(q, 1, &si, fence);
            } else {
                vr = d->fn.vkQueueSubmit(q, 0, NULL, fence);
            }
        }
        VK_DONE_RES(vr);
    }

    default:
        pthread_mutex_unlock(&d->mtx);
        if (pkt_flags & UGPU_FLAG_SYNC) {
            ugpu_host_reply(r, -ENOSYS, NULL, 0, NULL, 0);
        }
        return 0;
    }

#undef VK_DONE_REP
#undef VK_DONE_RES
#undef VK_DONE_EMPTY
}
