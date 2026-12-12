#ifndef TESSERA_V1_H
#define TESSERA_V1_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct TesseraJob TesseraJob;
/* No I/O. Bit 0 identity, bit 1 hosted billing. */
uint32_t tessera_capabilities_v1(void);
/* 1 activate and save, 2 restore and revoke, 3 refresh, 4 rotate and save,
   5 checkout, 6 portal. Paths are borrowed UTF-8 C strings, copied on entry.
   Pass an empty kit path for commands without a file. Null means refused. */
TesseraJob *tessera_start_v1(uint32_t command, const char *database, const char *kit);
/* Caller owns output. 0 pending, positive JSON byte count, negative errors:
   -1 invalid, -2 denied, -3 storage, -4 offline, -5 unsupported, -6 conflict.
   Read a terminal result exactly once. Use a buffer of at least 16384 bytes. */
int32_t tessera_poll_v1(TesseraJob *job, uint8_t *output, size_t capacity);
/* Serialize all operations per job. Cancels outstanding work. Free exactly once.
   A request may have committed. Refresh before retry. No callbacks. */
void tessera_release_v1(TesseraJob *job);
#ifdef __cplusplus
}
#endif
#endif
