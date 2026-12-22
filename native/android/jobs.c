#include "tessera.h"
#include <jni.h>
#include <string.h>

static void wipe(void *data, size_t n) {
    volatile unsigned char *p = data;
    while (n--) *p++ = 0;
}

#define ENTRY(name) Java_dance_quid_tessera_TesseraJob_##name

static int bytes(JNIEnv *env, jbyteArray src, char *dst, int cap, int binary) {
    if (!src) return -1;
    int n = (*env)->GetArrayLength(env, src);
    if (n >= cap) return -1;
    (*env)->GetByteArrayRegion(env, src, 0, n, (jbyte *)dst);
    if ((*env)->ExceptionCheck(env) || (!binary && memchr(dst, 0, n))) return -1;
    dst[n] = 0;
    return n;
}

JNIEXPORT jlong JNICALL ENTRY(begin)(JNIEnv *env, jclass cls, jint op, jbyteArray database,
        jbyteArray input, jbyteArray value, jbyteArray target, jint rights) {
    (void)cls;
    char db[4097], payload[4097], arg[129], id[65];
    if (bytes(env, database, db, sizeof db, 0) < 0 ||
        bytes(env, value, arg, sizeof arg, 0) < 0 ||
        bytes(env, target, id, sizeof id, 0) < 0) return 0;
    int n = bytes(env, input, payload, sizeof payload, op == 24);
    TesseraJob *job = NULL;
    if (n >= 0) {
        switch (op) {
            case 0: case 1: case 3: case 4:
                job = tessera_start_v2(op, db, payload); break;
            case 7: job = tessera_preview_recovery_v1(db, payload); break;
            case 8: job = tessera_recover_confirmed_v1(db, payload, arg); break;
            case 9: job = tessera_resume_recovery_v1(db, payload); break;
            case 11: case 12: case 13:
                job = tessera_manage_v1(op - 10, db, payload, arg, id, rights); break;
            case 21: case 22: case 23: case 24:
                job = tessera_pair_v1(op - 20, db, arg, (uint8_t *)payload, n); break;
        }
    }
    wipe(payload, sizeof payload);
    return (jlong)(uintptr_t)job;
}

JNIEXPORT jlong JNICALL ENTRY(beginNamed)(JNIEnv *env, jclass cls, jint mode, jbyteArray database,
        jbyteArray input, jbyteArray scheme, jbyteArray name, jbyteArray model, jbyteArray platform) {
    (void)cls;
    char db[4097], payload[513], uri[33], label[97], hardware[81], system[25];
    TesseraJob *job = NULL;
    int n = bytes(env, input, payload, sizeof payload, mode == 4);
    if (n >= 0 && bytes(env, database, db, sizeof db, 0) >= 0 &&
        bytes(env, scheme, uri, sizeof uri, 0) >= 0 &&
        bytes(env, name, label, sizeof label, 0) >= 0 &&
        bytes(env, model, hardware, sizeof hardware, 0) >= 0 &&
        bytes(env, platform, system, sizeof system, 0) >= 0) {
        job = tessera_pair_v2(mode, db, uri, (uint8_t *)payload, n, label, hardware, system);
    }
    wipe(payload, sizeof payload);
    wipe(label, sizeof label);
    wipe(hardware, sizeof hardware);
    wipe(system, sizeof system);
    return (jlong)(uintptr_t)job;
}

JNIEXPORT jint JNICALL ENTRY(read)(JNIEnv *env, jclass cls, jlong handle, jint op, jbyteArray out) {
    (void)cls;
    TesseraJob *job = (TesseraJob *)(uintptr_t)handle;
    if (!out || (*env)->GetArrayLength(env, out) < (op ? 512 : 16384)) return -1;
    uint8_t data[16384];
    size_t size = 0;
    int result = op ? tessera_pair_notice_v1(job, data, &size) : tessera_poll_v1(job, data, sizeof data);
    if (result > 0) {
        if (!op) size = (size_t)result;
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)size, (jbyte *)data);
        if (op) result = (result << 16) | (int)size;
    }
    wipe(data, sizeof data);
    return result;
}

JNIEXPORT jint JNICALL ENTRY(respond)(JNIEnv *env, jclass cls, jlong handle, jint kind, jbyteArray answer) {
    (void)cls;
    char data[65];
    int n = bytes(env, answer, data, sizeof data, 0);
    int result = n < 0 ? -1 : tessera_pair_reply_v1((TesseraJob *)(uintptr_t)handle, kind, (uint8_t *)data, n);
    wipe(data, sizeof data);
    return result;
}

JNIEXPORT void JNICALL ENTRY(stop)(JNIEnv *env, jclass cls, jlong handle, jboolean release) {
    (void)env;
    (void)cls;
    TesseraJob *job = (TesseraJob *)(uintptr_t)handle;
    if (release) tessera_release_v1(job);
    else tessera_cancel_v1(job);
}

JNIEXPORT jint JNICALL ENTRY(snapshot)(JNIEnv *env, jclass cls, jlong handle, jintArray out) {
    (void)cls;
    TesseraJobStatusV1 s;
    if (!out || (*env)->GetArrayLength(env, out) != 8 ||
        tessera_job_status_v1((TesseraJob *)(uintptr_t)handle, &s) != 0) return -1;
    const jint data[] = {s.stage, s.outcome, s.cause, s.action, s.verified_pages,
                         s.expiry, s.remaining_ms, s.retry_after_ms};
    (*env)->SetIntArrayRegion(env, out, 0, 8, data);
    return 0;
}
