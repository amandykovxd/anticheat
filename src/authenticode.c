#include "ac.h"

#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <bcrypt.h>

#include <string.h>

/*
 * Authenticode checks for publisher manifest entries. They run in the
 * user-mode collector only, never in a kernel callback. WinVerifyTrust is
 * asked not to fetch anything from the network and not to check revocation,
 * so a check reads the local file, the catalog database and the certificate
 * stores and returns; the outcome is telemetry, and every failure maps to a
 * state rather than an error path.
 *
 * The embedded signature is checked first. A file without one is looked up
 * in the system catalog database by its SHA-256 Authenticode hash, and the
 * first catalog that lists it is verified the same way; the catalog's signer
 * then stands for the file's.
 */

#define AC_AUTHENTICODE_CACHE_SIZE 256u

/*
 * SHA-256 catalog lookups came with Windows 8: CryptCATAdminAcquireContext2,
 * CryptCATAdminCalcHashFromFileHandle2 and the hCatAdmin member of
 * WINTRUST_CATALOG_INFO. The SDK declares them only for NTDDI_WIN8 and
 * later, while the collector builds for the Windows 7 API level, so they are
 * declared here and the two functions are looked up at run time. Where they
 * do not exist the catalog step fails and the file is reported unverified.
 */
typedef BOOL (WINAPI *AcCatAdminAcquireContext2)(
    HCATADMIN *cat_admin,
    const GUID *subsystem,
    PCWSTR hash_algorithm,
    const void *strong_hash_policy,
    DWORD flags);
typedef BOOL (WINAPI *AcCatAdminCalcHashFromFileHandle2)(
    HCATADMIN cat_admin,
    HANDLE file,
    DWORD *hash_size,
    BYTE *hash,
    DWORD flags);

/* WINTRUST_CATALOG_INFO followed by the hCatAdmin member of Windows 8. */
typedef struct AcWintrustCatalogInfo {
    WINTRUST_CATALOG_INFO info;
    HCATADMIN cat_admin;
} AcWintrustCatalogInfo;

AC_DRIVER_STATIC_ASSERT(
    sizeof(WINTRUST_CATALOG_INFO) ==
        offsetof(WINTRUST_CATALOG_INFO, pcCatalogContext) + sizeof(PCCTL_CONTEXT),
    "WINTRUST_CATALOG_INFO must end at pcCatalogContext");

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

/* A Win32 error as an HRESULT; never S_OK, so it cannot read as verified. */
static uint32_t ac_authenticode_error_status(DWORD error)
{
    return error == ERROR_SUCCESS
        ? (uint32_t)E_FAIL
        : (uint32_t)HRESULT_FROM_WIN32(error);
}

/* A step around WinVerifyTrust failed: the file is undecidable. */
static void ac_authenticode_fail(AcAuthenticodeResult *result, uint32_t status)
{
    result->state = AC_AUTHENTICODE_UNVERIFIED;
    result->source = AC_AUTHENTICODE_SOURCE_NONE;
    result->status = status;
    memset(&result->signer, 0, sizeof(result->signer));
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

/*
 * Runs WinVerifyTrust on the subject `data` names (its union choice is set
 * by the caller) and records the outcome as coming from `source`, with the
 * signer when it verified.
 */
static void ac_authenticode_run(
    WINTRUST_DATA *data,
    AcAuthenticodeSource source,
    AcAuthenticodeResult *result)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status;

    data->cbStruct = sizeof(*data);
    data->dwUIChoice = WTD_UI_NONE;
    data->fdwRevocationChecks = WTD_REVOKE_NONE;
    data->dwStateAction = WTD_STATEACTION_VERIFY;
    data->dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, data);
    result->status = (uint32_t)status;
    result->state = ac_authenticode_classify(result->status);
    result->source = source;
    memset(&result->signer, 0, sizeof(result->signer));
    if (result->state == AC_AUTHENTICODE_VERIFIED &&
        !ac_authenticode_read_signer(data->hWVTStateData, &result->signer)) {
        /* Verified, but the signer could not be read: undecidable. */
        result->state = AC_AUTHENTICODE_UNVERIFIED;
    }

    data->dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, data);
}

/* Moves the file pointer back to the start of the file. */
static bool ac_authenticode_rewind(HANDLE file)
{
    LARGE_INTEGER start;

    start.QuadPart = 0;
    return SetFilePointerEx(file, start, NULL, FILE_BEGIN) != FALSE;
}

/* Looks the Windows 8 catalog functions up in the loaded wintrust.dll. */
static bool ac_authenticode_catalog_functions(
    AcCatAdminAcquireContext2 *acquire_out,
    AcCatAdminCalcHashFromFileHandle2 *hash_out)
{
    HMODULE wintrust;
    FARPROC acquire;
    FARPROC hash;

    /* Loaded with the collector, which imports WinVerifyTrust from it. */
    wintrust = GetModuleHandleW(L"wintrust.dll");
    if (wintrust == NULL) {
        return false;
    }
    acquire = GetProcAddress(wintrust, "CryptCATAdminAcquireContext2");
    hash = GetProcAddress(wintrust, "CryptCATAdminCalcHashFromFileHandle2");
    if (acquire == NULL || hash == NULL ||
        sizeof(*acquire_out) != sizeof(acquire) ||
        sizeof(*hash_out) != sizeof(hash)) {
        return false;
    }
    memcpy(acquire_out, &acquire, sizeof(*acquire_out));
    memcpy(hash_out, &hash, sizeof(*hash_out));
    return true;
}

/*
 * Looks a file that has no embedded signature up in the system catalog
 * database (the DRIVER_ACTION_VERIFY subsystem: operating system components
 * and installed driver packages) by its SHA-256 Authenticode hash, computed
 * from the same handle, and verifies the first catalog that lists it.
 * `result` keeps the unsigned outcome of the embedded check when no catalog
 * lists the file; a step that fails makes it unverified.
 */
static void ac_authenticode_check_catalog(
    HANDLE file,
    const wchar_t *path,
    AcAuthenticodeResult *result)
{
    static const wchar_t hex_digits[] = L"0123456789ABCDEF";
    GUID subsystem = DRIVER_ACTION_VERIFY;
    AcCatAdminAcquireContext2 acquire_context;
    AcCatAdminCalcHashFromFileHandle2 calc_hash;
    HCATADMIN admin = NULL;
    HCATINFO catalog = NULL;
    CATALOG_INFO catalog_file;
    AcWintrustCatalogInfo catalog_info;
    WINTRUST_DATA data;
    BYTE hash[AC_SHA256_DIGEST_SIZE];
    DWORD hash_size = sizeof(hash);
    wchar_t tag[AC_SHA256_DIGEST_SIZE * 2u + 1u];
    DWORD index;

    if (!ac_authenticode_catalog_functions(&acquire_context, &calc_hash)) {
        ac_authenticode_fail(result, ac_authenticode_error_status(GetLastError()));
        return;
    }
    if (!acquire_context(&admin, &subsystem, BCRYPT_SHA256_ALGORITHM, NULL, 0)) {
        ac_authenticode_fail(result, ac_authenticode_error_status(GetLastError()));
        return;
    }
    /* The embedded check has read through the handle. */
    if (!ac_authenticode_rewind(file) || !calc_hash(admin, file, &hash_size, hash, 0)) {
        ac_authenticode_fail(result, ac_authenticode_error_status(GetLastError()));
        goto cleanup;
    }
    if (hash_size != sizeof(hash)) {
        ac_authenticode_fail(result, (uint32_t)HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
        goto cleanup;
    }
    catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, hash_size, 0, NULL);
    if (catalog == NULL) {
        const DWORD error = GetLastError();

        /* Not found means no catalog lists the file: it stays unsigned. */
        if (error != ERROR_NOT_FOUND && (HRESULT)error != CRYPT_E_NOT_FOUND) {
            ac_authenticode_fail(result, ac_authenticode_error_status(error));
        }
        goto cleanup;
    }
    memset(&catalog_file, 0, sizeof(catalog_file));
    catalog_file.cbStruct = sizeof(catalog_file);
    if (!CryptCATCatalogInfoFromContext(catalog, &catalog_file, 0)) {
        ac_authenticode_fail(result, ac_authenticode_error_status(GetLastError()));
        goto cleanup;
    }

    /* A catalog names its members by their hash in upper-case hex. */
    for (index = 0; index < hash_size; ++index) {
        tag[index * 2u] = hex_digits[hash[index] >> 4];
        tag[index * 2u + 1u] = hex_digits[hash[index] & 0x0fu];
    }
    tag[hash_size * 2u] = L'\0';

    memset(&catalog_info, 0, sizeof(catalog_info));
    catalog_info.info.cbStruct = sizeof(catalog_info);
    catalog_info.info.pcwszCatalogFilePath = catalog_file.wszCatalogFile;
    catalog_info.info.pcwszMemberTag = tag;
    catalog_info.info.pcwszMemberFilePath = path;
    catalog_info.info.hMemberFile = file;
    catalog_info.info.pbCalculatedFileHash = hash;
    catalog_info.info.cbCalculatedFileHash = hash_size;
    catalog_info.cat_admin = admin;
    if (!ac_authenticode_rewind(file)) {
        ac_authenticode_fail(result, ac_authenticode_error_status(GetLastError()));
        goto cleanup;
    }

    memset(&data, 0, sizeof(data));
    data.dwUnionChoice = WTD_CHOICE_CATALOG;
    data.pCatalog = &catalog_info.info;
    ac_authenticode_run(&data, AC_AUTHENTICODE_SOURCE_CATALOG, result);

cleanup:
    if (catalog != NULL) {
        (void)CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
    }
    (void)CryptCATAdminReleaseContext(admin, 0);
}

static void ac_authenticode_check_handle(
    HANDLE file,
    const wchar_t *path,
    AcAuthenticodeResult *result)
{
    WINTRUST_FILE_INFO file_info;
    WINTRUST_DATA data;

    memset(&file_info, 0, sizeof(file_info));
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path;
    file_info.hFile = file;

    memset(&data, 0, sizeof(data));
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    ac_authenticode_run(&data, AC_AUTHENTICODE_SOURCE_EMBEDDED, result);
    if (result->state == AC_AUTHENTICODE_UNSIGNED) {
        /* No embedded signature: a catalog may sign the file instead. */
        result->source = AC_AUTHENTICODE_SOURCE_NONE;
        ac_authenticode_check_catalog(file, path, result);
    }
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
