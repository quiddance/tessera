#include "tessera.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <io.h>
#define access _access
#define unlink _unlink
#define rmdir _rmdir
#define F_OK 0
#define pause_poll() Sleep(10)
#else
#include <unistd.h>
#define pause_poll() usleep(10000)
#endif

static int await_job(TesseraJob *job, uint8_t output[16384]) {
    assert(job);
    TesseraJobStatusV1 status;
    assert(tessera_job_status_v1(job, NULL) == -1);
    assert(tessera_job_status_v1(job, &status) == 0);
    int n = 0;
    for (int i = 0; i < 500 && n == 0; ++i) {
        n = tessera_poll_v1(job, output, 16384);
        if (!n) pause_poll();
    }
    assert(n != 0);
    assert(tessera_job_status_v1(job, &status) == 0);
    assert(status.outcome == (n > 0 ? TESSERA_COMPLETE : TESSERA_FAILED));
    assert(status.expiry == TESSERA_EXPIRY_NONE && status.remaining_ms == 0);
    assert(status.verified_pages == 0 && status.retry_after_ms == 0);
    if (n == -3) {
        assert(status.stage == TESSERA_STORAGE || status.stage == TESSERA_SAVE_KIT);
        assert(status.cause == TESSERA_STORAGE_ERROR && status.action == TESSERA_CHECK_STORAGE);
    } else if (n == -1) {
        assert(status.stage == TESSERA_READ_KIT);
        assert(status.cause == TESSERA_INVALID && status.action == TESSERA_ACTION_NONE);
    }
    tessera_cancel_v1(job);
    TesseraJobStatusV1 late;
    assert(tessera_job_status_v1(job, &late) == 0 && late.outcome == status.outcome);
    tessera_release_v1(job);
    return n;
}

int main(int argc, char **argv) {
    _Static_assert(sizeof(TesseraJobStatusV1) == 32, "status layout");
    assert(tessera_job_status_v1(NULL, NULL) == -1);
    tessera_cancel_v1(NULL);
    assert(tessera_capabilities_v1() == 1);
    assert(!tessera_start_v2(5, "/absent", ""));
    assert(!tessera_start_v2(10, "", ""));
    assert(tessera_start_v1(255, "", "") == NULL);
    assert(tessera_start_v1(1, NULL, NULL) == NULL);
    assert(tessera_poll_v1(NULL, NULL, 0) == -1);
    tessera_release_v1(NULL);
    assert(tessera_start_v1(0, "", "") == NULL);
    assert(tessera_start_v2(7, "", "") == NULL);
    assert(tessera_start_v1(7, "", "") == NULL);
    assert(tessera_start_v2(8, "", "") == NULL);
    /* An explicit directory must be empty, private and disposable. The
       extended check provisions a synthetic key and leaves it for the runner. */
    const char *dir = argc == 2 ? argv[1] : NULL;
#ifdef _WIN32
    assert(dir);
#else
    char temp[] = "/tmp/tessera-abi-XXXXXX";
    if (!dir) {
        dir = mkdtemp(temp);
        assert(dir);
    }
#endif
    assert(strlen(dir) < 220);
    char path[256];
    snprintf(path, sizeof(path), "%s/absent.sqlite", dir);
    TesseraJob *job = tessera_start_v2(0, path, "");
    uint8_t output[16384];
    int n = await_job(job, output);
    const char expected[] = "{\"state\":\"empty\"}";
    assert(n == sizeof(expected) - 1 && memcmp(output, expected, n) == 0);
    assert(!tessera_start_v2(7, path, "unexpected"));
    n = await_job(tessera_start_v2(7, path, ""), output);
    assert(n == sizeof(expected) - 1 && memcmp(output, expected, n) == 0);
    assert(access(path, F_OK) != 0);
    const char *device = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE";
    assert(!tessera_rename_device_v1(NULL, device, 1, "", "Desk"));
    assert(!tessera_rename_device_v1(path, "bad", 1, "", "Desk"));
    assert(!tessera_rename_device_v1(path, device, 1, "", "bad\nname"));
    job = tessera_rename_device_v1(path, device, 1, "", "Desk");
    assert(await_job(job, output) == -3);
    assert(!tessera_manage_v1(99, path, device, device, device, 0));
    assert(!tessera_manage_v1(TESSERA_REVOKE_DEVICE, path, device, "bad", device, 0));
    assert(!tessera_manage_v1(TESSERA_SET_PERMISSIONS, path, device, device, device, 8));
    assert(!tessera_manage_v1(TESSERA_CLOSE_IDENTITY, path, device, device, device, 0));
    job = tessera_manage_v1(TESSERA_REVOKE_DEVICE, path, device, device, device, 0);
    assert(await_job(job, output) == -3);
    job = tessera_manage_v1(TESSERA_CLOSE_IDENTITY, path, device, device, "", 0);
    assert(await_job(job, output) == -3);
    assert(!tessera_resume_recovery_v1(NULL, path));
    assert(!tessera_resume_recovery_v1(path, "relative"));
    assert(!tessera_preview_recovery_v1(NULL, path));
    assert(!tessera_preview_recovery_v1(path, "relative"));
    assert(!tessera_recover_confirmed_v1(path, path, NULL));
    assert(!tessera_recover_confirmed_v1(path, path, "invalid"));
    char kit[256];
    snprintf(kit, sizeof(kit), "%s/invalid.kit", dir);
    FILE *file = fopen(kit, "wx");
    assert(file);
    assert(fputs("synthetic invalid file", file) >= 0);
    assert(fclose(file) == 0);
    assert(await_job(tessera_preview_recovery_v1(path, kit), output) == -1);
    assert(await_job(tessera_recover_confirmed_v1(path, kit, device), output) == -1);
    assert(await_job(tessera_start_v2(2, path, kit), output) == -1);
    assert(await_job(tessera_resume_recovery_v1(path, kit), output) == -1);
    assert(access(path, F_OK) != 0);
#if defined(__linux__) || defined(_WIN32)
    if (argc == 2) {
        /* Exercise actual SQLite and platform credential I/O through a job.
           Refuse the existing kit before registration or any network access. */
        for (int i = 0; i < 2; ++i) {
            assert(await_job(tessera_start_v2(1, path, kit), output) == -3);
            assert(access(path, F_OK) == 0);
            n = await_job(tessera_start_v2(0, path, ""), output);
            assert(n == sizeof(expected) - 1 && memcmp(output, expected, n) == 0);
        }
        assert(await_job(tessera_preview_recovery_v1(path, kit), output) == -1);
    }
#endif
    assert(unlink(kit) == 0);
    if (argc == 1) assert(rmdir(dir) == 0);
    puts("Tessera C ABI passed");
    return 0;
}
