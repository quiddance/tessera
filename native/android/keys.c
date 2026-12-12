#include <jni.h>
#include <pthread.h>

static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;
static JavaVM *vm;
static jclass bridge;
static jmethodID access_record;

int ts_mobile_init(JNIEnv *env, jclass cls) {
    pthread_mutex_lock(&init_lock);
    if (!bridge) {
        if ((*env)->GetJavaVM(env, &vm) == JNI_OK) {
            access_record = (*env)->GetStaticMethodID(env, cls, "record", "(Z[B[B)Z");
            if (access_record) bridge = (*env)->NewGlobalRef(env, cls);
        }
    }
    int ok = bridge && (*env)->IsSameObject(env, cls, bridge);
    pthread_mutex_unlock(&init_lock);
    return ok;
}

int ts_mobile_record(int create, const unsigned char address[32], unsigned char record[64]) {
    pthread_mutex_lock(&init_lock);
    int ready = bridge != NULL;
    pthread_mutex_unlock(&init_lock);
    if (!ready) return 0;
    JNIEnv *env = NULL;
    jint status = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) {
        if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return 0;
    } else if (status != JNI_OK) return 0;
    int ok = 0;
    jbyteArray id = (*env)->NewByteArray(env, 32);
    jbyteArray data = id ? (*env)->NewByteArray(env, 64) : NULL;
    if (data) {
        (*env)->SetByteArrayRegion(env, id, 0, 32, (const jbyte *)address);
        if (create) (*env)->SetByteArrayRegion(env, data, 0, 64, (const jbyte *)record);
        ok = (*env)->CallStaticBooleanMethod(env, bridge, access_record, (jboolean)create, id, data);
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ok = 0; }
        if (ok && !create) (*env)->GetByteArrayRegion(env, data, 0, 64, (jbyte *)record);
        const jbyte zeros[64] = {0};
        (*env)->SetByteArrayRegion(env, data, 0, 64, zeros);
        (*env)->DeleteLocalRef(env, data);
    }
    if (id) (*env)->DeleteLocalRef(env, id);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ok = 0; }
    if (status == JNI_EDETACHED) (*vm)->DetachCurrentThread(vm);
    return ok;
}
