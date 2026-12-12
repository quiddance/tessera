#include <Security/Security.h>
#include <stdbool.h>
#include <string.h>

// Rust owns the fixed-size buffers. Use add-only, device-bound Keychain items.
int ts_mobile_record(int create, const unsigned char address[32], unsigned char record[64]) {
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!query) return 0;
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, CFSTR("dance.quid.tessera.mobile.v1"));
    char hex[65];
    const char *alphabet = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        hex[i*2] = alphabet[address[i] >> 4];
        hex[i*2+1] = alphabet[address[i] & 15];
    }
    hex[64] = 0;
    CFStringRef identifier = CFStringCreateWithCString(NULL, hex, kCFStringEncodingASCII);
    if (!identifier) { CFRelease(query); return 0; }
    CFDictionarySetValue(query, kSecAttrAccount, identifier);
    CFDictionarySetValue(query, kSecAttrSynchronizable, kCFBooleanFalse);
    CFDictionarySetValue(query, kSecAttrAccessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly);
    int ok = 0;
    if (create) {
        CFDataRef data = CFDataCreateWithBytesNoCopy(NULL, record, 64, kCFAllocatorNull);
        if (data) {
            CFDictionarySetValue(query, kSecValueData, data);
            ok = SecItemAdd(query, NULL) == errSecSuccess;
            CFRelease(data);
        }
    } else {
        CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
        CFTypeRef value = NULL;
        if (SecItemCopyMatching(query, &value) == errSecSuccess && value &&
            CFGetTypeID(value) == CFDataGetTypeID() && CFDataGetLength(value) == 64) {
            memcpy(record, CFDataGetBytePtr(value), 64);
            ok = 1;
        }
        if (value) CFRelease(value);
    }
    CFRelease(identifier);
    CFRelease(query);
    return ok;
}
