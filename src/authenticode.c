#include "ac.h"

#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>

#include <string.h>

/*
 * Authenticode checks for publisher manifest entries. They run in the
 * user-mode collector only, never in a kernel callback. WinVerifyTrust is
 * asked not to fetch anything from the network and not to check revocation,
 * so a check reads the local file and certificate stores and returns; the
 * outcome is telemetry, and every failure maps to a state rather than an
 * error path.
 */

#define AC_AUTHENTICODE_CACHE_SIZE 256u

typedef struct AcAuthenticodeCacheSlot {
    AcAuthenticodeFileKey key;
    AcAuthenticodeResult result;
    bool used;
} AcAuthenticodeCacheSlot;

static SRWLOCK g_authenticode_lock = SRWLOCK_INIT;
static AcAuthenticodeCacheSlot g_authenticode_cache[AC_AUTHENTICODE_CACHE_SIZE];
static size_t g_authenticode_next_slot;

static bool ac_authenticode_same_key(
    const AcAuthenticodeFileKey *left,
    const AcAuthenticodeFileKey *right)
{
    return left->size == right->size &&
           left->write_time == right->write_time &&
           left->file_index == right->file_index &&
           left->volume_serial == right->volume_serial;
}

static bool ac_authenticode_cache_find(
    const AcAuthenticodeFileKey *key,
    AcAuthenticodeResult *result_out)
{
    bool found = false;
    size_t index;

    AcquireSRWLockShared(&g_authenticode_lock);
    for (index = 0; index < AC_AUTHENTICODE_CACHE_SIZE; ++index) {
        const AcAuthenticodeCacheSlot *slot = &g_authenticode_cache[index];
        if (slot->used && ac_authenticode_same_key(&slot->key, key)) {
            *result_out = slot->result;
            found = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_authenticode_lock);
    return found;
}

/* Replaces the oldest slot once the cache is full. */
static void ac_authenticode_cache_store(
    const AcAuthenticodeFileKey *key,
    const AcAuthenticodeResult *result)
{
    AcAuthenticodeCacheSlot *slot;

    AcquireSRWLockExclusive(&g_authenticode_lock);
    slot = &g_authenticode_cache[g_authenticode_next_slot];
    slot->key = *key;
    slot->result = *result;
    slot->used = true;
    g_authenticode_next_slot = (g_authenticode_next_slot + 1u) % AC_AUTHENTICODE_CACHE_SIZE;
    ReleaseSRWLockExclusive(&g_authenticode_lock);
}

void ac_authenticode_cache_reset(void)
{
    AcquireSRWLockExclusive(&g_authenticode_lock);
    memset(g_authenticode_cache, 0, sizeof(g_authenticode_cache));
    g_authenticode_next_slot = 0;
    ReleaseSRWLockExclusive(&g_authenticode_lock);
}

AcAuthenticodeState ac_authenticode_classify(uint32_t status)
{
    switch ((HRESULT)status) {
    case ERROR_SUCCESS:
        return AC_AUTHENTICODE_VERIFIED;
    case TRUST_E_NOSIGNATURE:
    case TRUST_E_SUBJECT_FORM_UNKNOWN:
    case TRUST_E_PROVIDER_UNKNOWN:
        return AC_AUTHENTICODE_UNSIGNED;
    case TRUST_E_BAD_DIGEST:
    case TRUST_E_CERT_SIGNATURE:
    case TRUST_E_EXPLICIT_DISTRUST:
    case TRUST_E_SUBJECT_NOT_TRUSTED:
    case CERT_E_UNTRUSTEDROOT:
    case CERT_E_UNTRUSTEDTESTROOT:
    case CERT_E_CHAINING:
    case CERT_E_EXPIRED:
    case CERT_E_REVOKED:
    case CERT_E_WRONG_USAGE:
    case CRYPT_E_SECURITY_SETTINGS:
        return AC_AUTHENTICODE_INVALID;
    default:
        return AC_AUTHENTICODE_UNVERIFIED;
    }
}

/*
 * Reads the leaf signing certificate of a verified file: the SHA-256 of its
 * DER encoding and its simple display name. A name that does not fit is
 * left empty rather than truncated, so a subject entry never matches a
 * prefix.
 */
static bool ac_authenticode_read_signer(HANDLE state, AcManifestSigner *signer)
{
    CRYPT_PROVIDER_DATA *provider = WTHelperProvDataFromStateData(state);
    CRYPT_PROVIDER_SGNR *provider_signer;
    CRYPT_PROVIDER_CERT *provider_cert;
    PCCERT_CONTEXT certificate;
    wchar_t name[AC_MANIFEST_ENVELOPE_SUBJECT_SIZE];
    DWORD required;

    memset(signer, 0, sizeof(*signer));
    if (provider == NULL) {
        return false;
    }
    provider_signer = WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
    if (provider_signer == NULL) {
        return false;
    }
    provider_cert = WTHelperGetProvCertFromChain(provider_signer, 0);
    if (provider_cert == NULL || provider_cert->pCert == NULL) {
        return false;
    }
    certificate = provider_cert->pCert;
    if (certificate->pbCertEncoded == NULL || certificate->cbCertEncoded == 0) {
        return false;
    }
    ac_sha256(certificate->pbCertEncoded, certificate->cbCertEncoded, signer->certificate_sha256);

    required = CertGetNameStringW(
        certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, NULL, 0);
    if (required > 1u && required <= AC_MANIFEST_ENVELOPE_SUBJECT_SIZE &&
        CertGetNameStringW(
            certificate,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            NULL,
            name,
            AC_MANIFEST_ENVELOPE_SUBJECT_SIZE) == required &&
        !ac_wide_to_utf8(name, signer->subject, sizeof(signer->subject))) {
        signer->subject[0] = '\0';
    }
    return true;
}

static void ac_authenticode_check_handle(
    HANDLE file,
    const wchar_t *path,
    AcAuthenticodeResult *result)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO file_info;
    WINTRUST_DATA data;
    LONG status;

    memset(&file_info, 0, sizeof(file_info));
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path;
    file_info.hFile = file;

    memset(&data, 0, sizeof(data));
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);
    result->status = (uint32_t)status;
    result->state = ac_authenticode_classify(result->status);
    if (result->state == AC_AUTHENTICODE_VERIFIED &&
        !ac_authenticode_read_signer(data.hWVTStateData, &result->signer)) {
        /* Verified, but the signer could not be read: undecidable. */
        result->state = AC_AUTHENTICODE_UNVERIFIED;
    }

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);
}

void ac_authenticode_verify(
    const wchar_t *path,
    const AcAuthenticodeFileKey *key,
    AcAuthenticodeResult *result_out)
{
    BY_HANDLE_FILE_INFORMATION information;
    AcAuthenticodeFileKey observed;
    HANDLE file;

    if (result_out == NULL) {
        return;
    }
    memset(result_out, 0, sizeof(*result_out));
    result_out->state = AC_AUTHENTICODE_UNVERIFIED;
    result_out->status = (uint32_t)E_INVALIDARG;
    if (path == NULL) {
        return;
    }
    if (key != NULL && ac_authenticode_cache_find(key, result_out)) {
        result_out->from_cache = true;
        return;
    }

    file = CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        NULL);
    if (file == INVALID_HANDLE_VALUE) {
        result_out->status = (uint32_t)HRESULT_FROM_WIN32(GetLastError());
        return;
    }
    if (!GetFileInformationByHandle(file, &information)) {
        result_out->status = (uint32_t)HRESULT_FROM_WIN32(GetLastError());
        CloseHandle(file);
        return;
    }
    observed.size =
        ((uint64_t)information.nFileSizeHigh << 32) | (uint64_t)information.nFileSizeLow;
    observed.write_time =
        ((uint64_t)information.ftLastWriteTime.dwHighDateTime << 32) |
        (uint64_t)information.ftLastWriteTime.dwLowDateTime;
    observed.file_index =
        ((uint64_t)information.nFileIndexHigh << 32) | (uint64_t)information.nFileIndexLow;
    observed.volume_serial = information.dwVolumeSerialNumber;
    if (key != NULL && !ac_authenticode_same_key(key, &observed)) {
        /* Not the file the collector hashed: decide nothing. */
        result_out->status = (uint32_t)HRESULT_FROM_WIN32(ERROR_FILE_INVALID);
        CloseHandle(file);
        return;
    }

    ac_authenticode_check_handle(file, path, result_out);
    CloseHandle(file);
    if (key != NULL) {
        ac_authenticode_cache_store(key, result_out);
    }
}
