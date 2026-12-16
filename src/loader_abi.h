#pragma once
#include <stdint.h>

// shared between hypermap.exe and the kernel blob, dont reorder shit here
#define LOADER_ABI_MAGIC 0x4859454D41503236ULL
#define LOADER_POOL_TAG  0x7346744EU // 'NtFs'

// status codes in params->status
#define LP_STATUS_OK 0
#define LP_STATUS_ALLOC_FAILED 1
#define LP_STATUS_RELOC_ERROR 2
#define LP_STATUS_IMPORT_MODULE 3
#define LP_STATUS_IMPORT_FUNC 4
#define LP_STATUS_BAD_PARAMS 5

// scrub flags
#define LP_SCRUB_PIDDB_DELETED 0x1
#define LP_SCRUB_UNLOADED_CLEAR 0x2
#define LP_SCRUB_DPC_ARMED 0x4
#define LP_SCRUB_DPC_BLOB_COPY 0x8
#define LP_SCRUB_PIDDB_SKIPPED 0x10
#define LP_SCRUB_UNLOADED_SKIP 0x20
#define LP_SCRUB_DPC_SKIPPED 0x40
#define LP_SCRUB_NAME_CLEARED 0x80
#define LP_SCRUB_NAME_SKIPPED 0x100

// diag slots
#define LP_DIAG_PIDDB_TOTAL 0
#define LP_DIAG_PIDDB_FLAGS 1 // found | deleted<<1 | len<<8
#define LP_DIAG_UNL_VALID 2
#define LP_DIAG_UNL_MATCHES 3
#define LP_DIAG_UNL_CLEARED 4
#define LP_DIAG_FAIL_MOD_LO 5
#define LP_DIAG_FAIL_MOD_HI 6
#define LP_DIAG_FAIL_FN_LO 7
#define LP_DIAG_FAIL_FN_HI 8
#define LP_DIAG_ENTRY_METHOD 9
#define LP_DIAG_PIDDB_VALID 10
#define LP_DIAG_EXTRA 11

#define LP_VERIFY_MAGIC 0x48565246ULL

typedef struct _LOADER_PARAMS {
    uint64_t magic;
    uint64_t user_image;
    uint64_t image_size;
    uint64_t nt_base;
    uint64_t hal_base;
    uint64_t entry_rva;
    uint64_t alloc_base;   // out
    uint64_t status;       // out
    uint64_t driver_status; // out
    uint64_t scrub_status; // out
    uint64_t diag[12];     // out
    uint64_t piddb_lock_va;
    uint64_t piddb_table_va;
    uint64_t unloaded_va;
    uint64_t nt_image_size;
    uint64_t dpc_blob_va;
    uint64_t dpc_blob_size;
    uint64_t dpc_entry_off;
    uint64_t alloc_total;  // out
    uint64_t reserved;
    uint64_t poolbig_table_va;
    uint64_t poolbig_size_va;
    uint64_t verify_marker; // out
    uint64_t bigpool_status; // out (1 cleared, 2 mismatch, 0 not found)
    uint64_t poolbig_stride; // in: 0x18 or 0x20 hint, blob tries both
    uint64_t poolbig_cand[16]; // in: up to 8 (table_va, size_va) pairs
    uint64_t poolbig_cand_count; // in: number of pairs (0..8)
} LOADER_PARAMS;
