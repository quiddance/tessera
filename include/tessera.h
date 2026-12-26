#ifndef TESSERA_V1_H
#define TESSERA_V1_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct TesseraJob TesseraJob;
/* Only defined by a folio-distribution SDK. Static UTF-8, never free. */
const char *tessera_folio_owner_origin_v1(void);
const char *tessera_folio_viewer_origin_v1(void);
/* Folio SDK only. Borrowed request bytes copied before returning.
   Poll with a 12 MiB buffer. Only explicit publish may register an empty device. */
TesseraJob *tessera_folio_v1(const char *database, const uint8_t *body, size_t length);
/* No I/O. Bit 0 identity, bit 1 hosted billing. */
uint32_t tessera_capabilities_v1(void);
/* Preview only. Zero if the platform or enrollment feature is absent. */
uint32_t tessera_pair_available_v1(void);
enum TesseraPairModeV1 {
    TESSERA_HOST_LINK=1, TESSERA_HOST_QR=2, TESSERA_JOIN_LINK=3, TESSERA_JOIN_QR=4
};
enum TesseraPairNoticeV1 {
    TESSERA_LINK=1, TESSERA_QR=2, TESSERA_DISPLAY_CODE=3, TESSERA_ENTER_CODE=4,
    TESSERA_APPROVE_SERVICE_DEVICE=5, TESSERA_WAIT_APPROVAL=6
};
/* Use a trusted URI scheme. Pass NULL,0 as host or the link/QR bytes as guest.
   All inputs copied. Use regular job status, poll, cancel and release. */
TesseraJob *tessera_pair_v1(uint32_t mode, const char *database, const char *scheme,
    const uint8_t *input, size_t length);
/* Both peers must opt in. Additional borrowed UTF-8 C strings are display
   metadata shared with the other device (96/80/24 bytes maximum).
   Notice 7 replaces 5 with JSON {id,info:{name,model,platform}}.
   Reply to 7 with the exact id bytes only, after explicit approval.
   Refresh may include the optional info object on paired devices. */
#define TESSERA_APPROVE_NAMED_DEVICE 7
/* Notice 8 has no payload. Show a code error and request fresh input on
   this same job before its original expiry. Reply once with kind 4. */
#define TESSERA_INVALID_PAIRING_CODE 8
TesseraJob *tessera_pair_v2(uint32_t mode, const char *database, const char *scheme,
    const uint8_t *input, size_t length, const char *name, const char *model,
    const char *platform);
/* Poll while running. Returns 0 when empty, -1 invalid, positive notice kind.
   Provide 512 bytes. Output is not NUL terminated. Clear after use. Keep QR
   and digits off the clipboard, out of links, files, analytics and logs. */
int32_t tessera_pair_notice_v1(TesseraJob *job, uint8_t output[512], size_t *length);
/* Reply once only to 4 (eight ASCII digits), 5 or 7 (exact displayed device ID
   after explicit user approval of service-only rights). Cancel on dismissal.
   Zero on acceptance. Refresh after a paired result or uncertain commit. */
int32_t tessera_pair_reply_v1(TesseraJob *job, uint32_t kind, const uint8_t *data, size_t length);
/* 1 activate and save, 2 restore and revoke, 3 refresh, 4 rotate and save,
   5 checkout, 6 portal. Paths are borrowed UTF-8 C strings, copied on entry.
   Pass an empty kit path for commands without a file. Null means refused. */
TesseraJob *tessera_start_v1(uint32_t command, const char *database, const char *kit);
/* V2 adds 0 for read-only local presence without keys or network. Use an
   empty kit path. Explicit refresh (3) can resume pending work. Command 7
   verifies a saved account online but never submits pending work. Commands
   8 and 9 start quarterly and annual checkout. Command 5 selects monthly.
   Command 10 requests public pricing without storage or identity. Pass two
   empty paths. Returns a JSON array of months, currency and amount. See README
   for status and device fields. Use the same v1 poll and release functions. */
TesseraJob *tessera_start_v2(uint32_t command, const char *database, const char *kit);
/* Explicit online verification only. Use the real provider database path even
   on a fresh installation. No local writes, session issuance or device changes.
   Returns recoveryPreview with generation, revision, deviceCount, head, canRecover.
   All strings are borrowed NUL-terminated UTF-8, copied before return. */
TesseraJob *tessera_preview_recovery_v1(const char *database, const char *kit);
/* Destructive. Requires explicit approval to replace ALL prior devices and
   the exact head from a preview with canRecover=true. Never retry automatically.
   Use the same paths. Poll/release both jobs with the existing v1 functions. */
TesseraJob *tessera_recover_confirmed_v1(const char *database, const char *kit,
    const char *confirmed_head);
/* Set the current installation's encrypted display name. Borrowed UTF-8 strings.
   Pass the exact device, revision and previous name from a verified snapshot.
   Empty string means no name. Poll/release as above. No cloud requests. */
TesseraJob *tessera_rename_device_v1(const char *database, const char *device,
    uint64_t revision, const char *previous, const char *name);
/* Explicitly resume a previously confirmed pending takeover with its kit.
   Never creates a new identity or signs a new transition. Returns recovered. */
TesseraJob *tessera_resume_recovery_v1(const char *database, const char *kit);
enum TesseraManagementV1 {
    TESSERA_REVOKE_DEVICE=1, TESSERA_SET_PERMISSIONS=2, TESSERA_CLOSE_IDENTITY=3
};
/* Explicit approval required. Use identity and head from the same connected
   v2 result. Device is an active device ID, or "" for closure. Rights is 0
   except for SET_PERMISSIONS (mask 0..7). All strings are borrowed UTF-8.
   Refresh after success. Never automatically retry a mutation. */
TesseraJob *tessera_manage_v1(uint32_t action, const char *database, const char *identity,
    const char *head, const char *device, uint32_t rights);
/* A snapshot has no identifiers, secrets or borrowed pointers. Read even
   after a terminal poll, before release. Returns 0 on success, -1 on null.
   Serialize status, poll, cancellation and release for a single handle. */
typedef struct TesseraJobStatusV1 {
    uint32_t stage, outcome, cause, action, verified_pages;
    uint32_t expiry, remaining_ms, retry_after_ms;
} TesseraJobStatusV1;
enum TesseraStageV1 {
    TESSERA_STARTING=0, TESSERA_STORAGE=1, TESSERA_READ_KIT=2, TESSERA_SAVE_KIT=3,
    TESSERA_RECOVERY_HISTORY=4, TESSERA_MEMBERSHIP=5, TESSERA_REGISTER=6,
    TESSERA_TAKEOVER=7, TESSERA_COMMIT=8, TESSERA_ENTITLEMENTS=9,
    TESSERA_CHECKOUT=10, TESSERA_PORTAL=11, TESSERA_RENAME=12, TESSERA_PAIRING=13
};
enum TesseraOutcomeV1 {
    TESSERA_RUNNING=0, TESSERA_COMPLETE=1, TESSERA_FAILED=2,
    TESSERA_CANCELLED=3, TESSERA_PARTIAL=4
};
enum TesseraCauseV1 {
    TESSERA_CAUSE_NONE=0, TESSERA_INVALID=1, TESSERA_DENIED=2,
    TESSERA_STORAGE_ERROR=3, TESSERA_OFFLINE=4, TESSERA_UNSUPPORTED=5,
    TESSERA_CONFLICT=6, TESSERA_ENTROPY=7, TESSERA_THROTTLED=8, TESSERA_TIMED_OUT=9
};
enum TesseraActionV1 {
    TESSERA_ACTION_NONE=0, TESSERA_RETRY_READ=1, TESSERA_REFRESH=2,
    TESSERA_REVIEW=3, TESSERA_CHECK_STORAGE=4
};
enum TesseraExpiryV1 {
    TESSERA_EXPIRY_NONE=0, TESSERA_HISTORY_BUDGET=1,
    TESSERA_SESSION_WINDOW=2, TESSERA_PAIRING_WINDOW=3
};
int32_t tessera_job_status_v1(const TesseraJob *job, TesseraJobStatusV1 *output);
/* Cooperative stop. Keep polling for the actual outcome. Release exactly once. */
void tessera_cancel_v1(TesseraJob *job);
/* Caller owns output. 0 pending, positive JSON byte count, negative errors:
   -1 invalid, -2 denied, -3 storage, -4 offline, -5 unsupported, -6 conflict,
   -7 cancelled after an explicit cancel request.
   Read a terminal result exactly once. Use a buffer of at least 16384 bytes. */
int32_t tessera_poll_v1(TesseraJob *job, uint8_t *output, size_t capacity);
/* Serialize all operations per job. Cancels outstanding work. Free exactly once.
   A request may have committed. Refresh before retry. No callbacks. */
void tessera_release_v1(TesseraJob *job);
#ifdef __cplusplus
}
#endif
#endif
