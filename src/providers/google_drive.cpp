#include "google_drive_provider.h"
#include "file_util.h"
#include "http_util.h"
#include "json.h"
#include "log.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <thread>
#include <chrono>
#include <random>
#include <fstream>
#include <atomic>
#include <mutex>
#include <vector>

#ifdef _WIN32
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#endif

using HttpUtil::UrlEncode;
using HttpUtil::Iso8601ToUnix;
using HttpUtil::UnixToIso8601;
using HttpUtil::HttpResp;

namespace {

// Portable RFC 1321 MD5 returning 32-char lowercase hex (matches Drive's md5Checksum).
std::string ComputeMd5Hex(const uint8_t* data, size_t len) {
    static constexpr uint32_t kShifts[64] = {
        7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
        5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
        4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
        6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
    };
    static constexpr uint32_t kTable[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
        0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
        0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
        0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
        0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
        0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
        0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
        0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
        0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
        0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
        0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
        0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
        0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
        0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
    };

    uint32_t h0 = 0x67452301u;
    uint32_t h1 = 0xefcdab89u;
    uint32_t h2 = 0x98badcfeu;
    uint32_t h3 = 0x10325476u;

    uint64_t bitLen = static_cast<uint64_t>(len) * 8u;
    size_t paddedLen = ((len + 8u) / 64u + 1u) * 64u;
    std::vector<uint8_t> msg(paddedLen, 0);
    if (len > 0 && data != nullptr) {
        std::memcpy(msg.data(), data, len);
    }
    msg[len] = 0x80u;
    for (int i = 0; i < 8; ++i) {
        msg[paddedLen - 8u + static_cast<size_t>(i)] =
            static_cast<uint8_t>((bitLen >> (i * 8)) & 0xffu);
    }

    auto rotl = [](uint32_t x, uint32_t c) -> uint32_t {
        return (x << c) | (x >> (32u - c));
    };

    for (size_t offset = 0; offset < paddedLen; offset += 64u) {
        uint32_t w[16];
        for (size_t i = 0; i < 16; ++i) {
            size_t p = offset + i * 4u;
            w[i] = static_cast<uint32_t>(msg[p]) |
                   (static_cast<uint32_t>(msg[p + 1u]) << 8) |
                   (static_cast<uint32_t>(msg[p + 2u]) << 16) |
                   (static_cast<uint32_t>(msg[p + 3u]) << 24);
        }

        uint32_t a = h0, b = h1, c = h2, d = h3;
        for (uint32_t i = 0; i < 64u; ++i) {
            uint32_t f = 0, g = 0;
            if (i < 16u) {
                f = (b & c) | ((~b) & d);
                g = i;
            } else if (i < 32u) {
                f = (d & b) | ((~d) & c);
                g = (5u * i + 1u) % 16u;
            } else if (i < 48u) {
                f = b ^ c ^ d;
                g = (3u * i + 5u) % 16u;
            } else {
                f = c ^ (b | (~d));
                g = (7u * i) % 16u;
            }
            uint32_t temp = d;
            d = c;
            c = b;
            b = b + rotl(a + f + kTable[i] + w[g], kShifts[i]);
            a = temp;
        }
        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
    }

    uint32_t words[4] = {h0, h1, h2, h3};
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(32, '0');
    for (size_t i = 0; i < 4; ++i) {
        for (size_t b = 0; b < 4; ++b) {
            uint8_t byte = static_cast<uint8_t>((words[i] >> (b * 8)) & 0xffu);
            out[(i * 4 + b) * 2] = kHex[(byte >> 4) & 0x0fu];
            out[(i * 4 + b) * 2 + 1] = kHex[byte & 0x0fu];
        }
    }
    return out;
}

} // namespace

// clasp (Google's Apps Script CLI) OAuth credentials
static constexpr const char* CLIENT_ID =
    "1072944905499-vm2v2i5dvn0a0d2o4ca36i1vge8cvbn0.apps.googleusercontent.com";
static constexpr const char* CLIENT_SECRET = "v6V3fKV_zWU7iw1DrpO1rknX";

std::string GoogleDriveProvider::BuildRefreshBody(const std::string& refreshToken) const {
    return "client_id=" + UrlEncode(CLIENT_ID) +
        "&client_secret=" + UrlEncode(CLIENT_SECRET) +
        "&refresh_token=" + UrlEncode(refreshToken) +
        "&grant_type=refresh_token";
}

bool GoogleDriveProvider::IsRateLimited(int status, const std::string& body) const {
    if (status == 429) return true;
    if (status != 403) return false;
    if (body.find("storageQuotaExceeded") != std::string::npos) return false;
    return body.find("rateLimitExceeded") != std::string::npos ||
           body.find("RateLimitExceeded") != std::string::npos ||
           body.find("Quota exceeded") != std::string::npos;
}

std::string GoogleDriveProvider::EscapeQuery(const std::string& s) const {
    std::string out;
    for (char c : s) {
        if (c == '\'') out += "\\'";
        else if (c == '\\') out += "\\\\";
        else if (c == '\"') out += "\\\"";
        else out += c;
    }
    return out;
}

std::string GoogleDriveProvider::BuildChildCacheKey(const std::string& parentId,
                                                     const std::string& name) const {
    if (parentId.empty() || name.empty()) return {};
    return parentId + "/" + name;
}

void GoogleDriveProvider::SetLocalCacheDir(const std::string& dir) {
    if (dir.empty()) return;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_cacheDir = dir;
        m_cachePath = FileUtil::PathToUtf8(FileUtil::Utf8ToPath(dir) / "gdrive_id_cache.json");
    }
    LoadIdCache();
}

void GoogleDriveProvider::Shutdown() {
    SaveIdCache(/*force=*/true);
    CloudProviderBase::Shutdown();
}

bool GoogleDriveProvider::IsCacheableMetadataName(const std::string& leafName) const {
    return leafName == "state.cloudredirect" || leafName == "stats.json";
}

bool GoogleDriveProvider::IsCacheableMetadata(const std::string& leafName,
                                              const uint8_t* data, size_t len) const {
    return IsCacheableMetadataName(leafName) && data != nullptr && len > 0 &&
           len <= 1024 * 1024 && std::memchr(data, '\0', len) == nullptr;
}

void GoogleDriveProvider::LoadIdCache() {
    std::string cachePath;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        cachePath = m_cachePath;
    }
    if (cachePath.empty()) return;

    std::ifstream in(FileUtil::Utf8ToPath(cachePath), std::ios::binary);
    if (!in) return;
    std::string content((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
    if (content.empty()) return;

    auto root = Json::Parse(content);
    if (root.type != Json::Type::Object) return;
    if (root["v"].integer() != 1) return;
    if (root["client_id"].str() != CLIENT_ID) return;

    size_t folderCount = 0;
    size_t fileCount = 0;
    size_t metaCount = 0;
    bool hasToken = false;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto& folders = root["folders"];
        if (folders.type == Json::Type::Object) {
            for (const auto& [k, v] : folders.objVal) {
                if (v.type == Json::Type::String && !v.strVal.empty()) {
                    m_folders[k] = v.strVal;
                }
            }
        }
        auto& files = root["files"];
        if (files.type == Json::Type::Object) {
            for (const auto& [k, v] : files.objVal) {
                if (v.type == Json::Type::String && !v.strVal.empty()) {
                    m_files[k] = v.strVal;
                }
            }
        }
        auto& meta = root["meta_cache"];
        if (meta.type == Json::Type::Object) {
            for (const auto& [k, v] : meta.objVal) {
                if (v.type == Json::Type::String && !v.strVal.empty()) {
                    std::string md5 = ComputeMd5Hex(
                        reinterpret_cast<const uint8_t*>(v.strVal.data()), v.strVal.size());
                    m_metaContentCache[k] = {v.strVal, std::move(md5)};
                }
            }
        }
        auto& accts = root["accounts_prefetched"];
        if (accts.type == Json::Type::Array) {
            for (const auto& v : accts.arrVal) {
                if (v.type == Json::Type::Number && v.integer() > 0) {
                    m_persistedPrefetchedAccounts.insert(static_cast<uint32_t>(v.integer()));
                }
            }
        }
        m_changesToken = root["changes_token"].str();
        m_changesSyncedOnce = false;
        m_cacheDirty = false;
        folderCount = m_folders.size();
        fileCount = m_files.size();
        metaCount = m_metaContentCache.size();
        hasToken = !m_changesToken.empty();
    }
    LOG("[GDrive] Loaded ID cache: %zu folder(s), %zu file(s), %zu meta entry(ies), changesToken=%d",
        folderCount, fileCount, metaCount, hasToken ? 1 : 0);
}

void GoogleDriveProvider::SaveIdCache(bool force) {
    std::string cacheDir;
    std::string cachePath;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        if (m_cachePath.empty() || !m_cacheDirty) return;
        auto now = std::chrono::steady_clock::now();
        if (!force && m_lastCacheSave.time_since_epoch().count() > 0 &&
            now - m_lastCacheSave < std::chrono::seconds(5)) {
            return;
        }
        cacheDir = m_cacheDir;
        cachePath = m_cachePath;
    }

    // If the user reset the local cache directory while running, never resurrect it.
    std::error_code ec;
    if (cacheDir.empty() || !std::filesystem::is_directory(FileUtil::Utf8ToPath(cacheDir), ec) || ec) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_cacheDirty = false;
        return;
    }

    std::string json;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        if (m_cachePath.empty() || !m_cacheDirty) return;
        auto root = Json::Object();
        root.objVal["v"] = Json::Number(1);
        root.objVal["client_id"] = Json::String(CLIENT_ID);
        root.objVal["changes_token"] = Json::String(m_changesToken);

        auto folders = Json::Object();
        size_t n = 0;
        for (const auto& [k, v] : m_folders) {
            if (++n > 4096) break;
            folders.objVal[k] = Json::String(v);
        }
        root.objVal["folders"] = std::move(folders);

        auto files = Json::Object();
        n = 0;
        for (const auto& [k, v] : m_files) {
            if (++n > 4096) break;
            files.objVal[k] = Json::String(v);
        }
        root.objVal["files"] = std::move(files);

        auto meta = Json::Object();
        n = 0;
        for (const auto& [k, v] : m_metaContentCache) {
            if (++n > 256) break;
            meta.objVal[k] = Json::String(v.content);
        }
        root.objVal["meta_cache"] = std::move(meta);

        auto accts = Json::Array();
        for (uint32_t acct : m_persistedPrefetchedAccounts) {
            accts.arrVal.push_back(Json::Number(static_cast<double>(acct)));
        }
        root.objVal["accounts_prefetched"] = std::move(accts);

        json = Json::Stringify(root);
        m_cacheDirty = false;
        m_lastCacheSave = std::chrono::steady_clock::now();
    }

    (void)FileUtil::AtomicWriteText(cachePath, json);
}

void GoogleDriveProvider::EnsureChangesStartToken() {
    if (WasRecentlyRateLimited()) return;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        if (m_cachePath.empty() || !m_changesToken.empty()) return;
    }

    auto r = ApiGet("/drive/v3/changes/startPageToken");
    if (r.status != 200) return;

    auto j = Json::Parse(r.body);
    std::string tok = j["startPageToken"].str();
    if (tok.empty()) return;

    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    if (m_changesToken.empty()) {
        m_changesToken = std::move(tok);
        m_changesSyncedAt = std::chrono::steady_clock::now();
        m_changesSyncedOnce = true;
        m_cacheDirty = true;
    }
}

bool GoogleDriveProvider::EnsureChangesSynced() {
    static constexpr auto kChangesFreshTTL = std::chrono::seconds(15);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        if (m_cachePath.empty() || m_changesToken.empty()) return false;
        if (m_changesSyncedOnce &&
            std::chrono::steady_clock::now() - m_changesSyncedAt < kChangesFreshTTL) {
            return true;
        }
    }

    std::lock_guard<std::mutex> pLock(m_prefetchMtx);
    std::string pageToken;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        if (m_cachePath.empty() || m_changesToken.empty()) return false;
        if (m_changesSyncedOnce &&
            std::chrono::steady_clock::now() - m_changesSyncedAt < kChangesFreshTTL) {
            return true;
        }
        pageToken = m_changesToken;
    }

    struct ChangeEntry {
        std::string fileId;
        bool removed = false;
        bool hasFile = false;
        std::string id;
        std::string name;
        std::string mimeType;
        std::string md5Checksum;
        bool trashed = false;
        std::vector<std::string> parents;
    };
    std::vector<ChangeEntry> collected;
    std::string newStartPageToken;

    do {
        std::string url = "/drive/v3/changes?pageToken=" + UrlEncode(pageToken) +
                          "&fields=nextPageToken,newStartPageToken,changes(fileId,removed,file(id,name,mimeType,parents,trashed,md5Checksum))&pageSize=100";
        auto r = ApiGet(url);
        if (r.status == 400 || r.status == 404 || r.status == 410) {
            LOG("[GDrive] Changes token invalid/expired (HTTP %d); resetting cache", r.status);
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_changesToken.clear();
            m_metaContentCache.clear();
            m_persistedPrefetchedAccounts.clear();
            m_prefetchedAccounts.clear();
            m_changesSyncedOnce = false;
            m_cacheDirty = true;
            return false;
        }
        if (r.status != 200) {
            return false;
        }

        auto j = Json::Parse(r.body);
        auto& changes = j["changes"];
        if (changes.type == Json::Type::Array) {
            for (size_t i = 0; i < changes.size(); ++i) {
                const auto& ch = changes[i];
                ChangeEntry entry;
                entry.fileId = ch["fileId"].str();
                entry.removed = ch["removed"].boolean();
                const auto& f = ch["file"];
                if (f.type == Json::Type::Object) {
                    entry.hasFile = true;
                    entry.id = f["id"].str();
                    entry.name = f["name"].str();
                    entry.mimeType = f["mimeType"].str();
                    entry.md5Checksum = f["md5Checksum"].str();
                    entry.trashed = f["trashed"].boolean();
                    const auto& parents = f["parents"];
                    if (parents.type == Json::Type::Array) {
                        for (size_t p = 0; p < parents.size(); ++p) {
                            std::string pid = parents[p].str();
                            if (!pid.empty()) entry.parents.push_back(std::move(pid));
                        }
                    }
                }
                collected.push_back(std::move(entry));
            }
        }
        pageToken = j["nextPageToken"].str();
        std::string nextStart = j["newStartPageToken"].str();
        if (!nextStart.empty()) newStartPageToken = std::move(nextStart);
    } while (!pageToken.empty());

    auto isAllDigits = [](const std::string& s) {
        if (s.empty()) return false;
        for (char c : s) {
            if (c < '0' || c > '9') return false;
        }
        return true;
    };

    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        std::unordered_map<std::string, std::string> acctFolderToId;
        for (const auto& [k, v] : m_folders) {
            if (k.rfind("acct_", 0) == 0 && !v.empty()) {
                acctFolderToId[v] = k.substr(5);
            }
        }

        auto maybeEvictMeta = [&](const std::string& targetId, const std::string& remoteMd5) {
            if (targetId.empty()) return;
            auto cit = m_metaContentCache.find(targetId);
            if (cit == m_metaContentCache.end()) return;
            if (remoteMd5.empty() || cit->second.md5Checksum.empty() ||
                cit->second.md5Checksum != remoteMd5) {
                m_metaContentCache.erase(cit);
            }
        };

        for (const auto& ch : collected) {
            if (ch.removed || ch.trashed) {
                if (!ch.fileId.empty()) m_metaContentCache.erase(ch.fileId);
                if (!ch.id.empty()) m_metaContentCache.erase(ch.id);
                std::string targetId = !ch.fileId.empty() ? ch.fileId : ch.id;
                if (!targetId.empty()) {
                    InvalidateFileByIdLocked(targetId);
                    InvalidateFolderById(targetId);
                }
            } else {
                maybeEvictMeta(ch.fileId, ch.md5Checksum);
                if (ch.id != ch.fileId) maybeEvictMeta(ch.id, ch.md5Checksum);

                if (ch.hasFile && !ch.id.empty() && !ch.name.empty()) {
                    bool isFolder = (ch.mimeType == "application/vnd.google-apps.folder");
                    for (const auto& parentId : ch.parents) {
                        auto lit = m_listedFolders.find(parentId);
                        if (lit != m_listedFolders.end()) {
                            lit->second.freshlyCreated = false;
                            lit->second.hasItems = false;
                            lit->second.items.clear();
                        }
                        if (isFolder) {
                            auto ait = acctFolderToId.find(parentId);
                            if (ait != acctFolderToId.end() && isAllDigits(ch.name)) {
                                std::string appKey = "app_" + ait->second + "_" + ch.name;
                                m_folders[appKey] = ch.id;
                                m_missingFolders.erase(appKey);
                            }
                            m_folders[BuildChildCacheKey(parentId, ch.name)] = ch.id;
                        } else {
                            auto key = BuildChildCacheKey(parentId, ch.name);
                            if (!key.empty()) {
                                m_files[key] = ch.id;
                                m_missingFiles.erase(key);
                            }
                        }
                    }
                }
            }
        }

        if (!newStartPageToken.empty()) {
            m_changesToken = std::move(newStartPageToken);
        }
        auto now = std::chrono::steady_clock::now();
        m_changesSyncedAt = now;
        m_changesSyncedOnce = true;
        for (uint32_t acct : m_persistedPrefetchedAccounts) {
            m_prefetchedAccounts[acct] = now;
        }
        m_cacheDirty = true;
    }

    LOG("[GDrive] Changes API synced: %zu change(s)", collected.size());
    SaveIdCache(/*force=*/false);
    return true;
}

void GoogleDriveProvider::CacheFolderChild(const std::string& parentId,
                                            const std::string& name,
                                            const std::string& id) {
    auto key = BuildChildCacheKey(parentId, name);
    if (key.empty() || id.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto it = m_folders.find(key);
    if (it == m_folders.end() || it->second != id) {
        m_folders[key] = id;
        m_cacheDirty = true;
    }
}

void GoogleDriveProvider::CacheFileChild(const std::string& parentId,
                                          const std::string& name,
                                          const std::string& id) {
    auto key = BuildChildCacheKey(parentId, name);
    if (key.empty() || id.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto it = m_files.find(key);
    if (it == m_files.end() || it->second != id) {
        m_files[key] = id;
        m_cacheDirty = true;
    }
    m_missingFiles.erase(key);
}

void GoogleDriveProvider::InvalidateFolderChild(const std::string& parentId,
                                                 const std::string& name) {
    auto key = BuildChildCacheKey(parentId, name);
    if (key.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    if (m_folders.erase(key) > 0) m_cacheDirty = true;
}

void GoogleDriveProvider::InvalidateFileChild(const std::string& parentId,
                                               const std::string& name) {
    auto key = BuildChildCacheKey(parentId, name);
    if (key.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto it = m_files.find(key);
    if (it != m_files.end()) {
        m_metaContentCache.erase(it->second);
        m_files.erase(it);
        m_cacheDirty = true;
    }
}

void GoogleDriveProvider::InvalidateFileByIdLocked(const std::string& fileId) {
    if (fileId.empty()) return;
    if (m_metaContentCache.erase(fileId) > 0) m_cacheDirty = true;
    for (auto it = m_files.begin(); it != m_files.end(); ) {
        if (it->second == fileId) {
            it = m_files.erase(it);
            m_cacheDirty = true;
        } else {
            ++it;
        }
    }
}

void GoogleDriveProvider::InvalidateFilesInFolder(const std::string& folderId) {
    if (folderId.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    std::string prefix = folderId + "/";
    for (auto it = m_files.begin(); it != m_files.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            it = m_files.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = m_missingFiles.begin(); it != m_missingFiles.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            it = m_missingFiles.erase(it);
        } else {
            ++it;
        }
    }
}

void GoogleDriveProvider::InvalidateFolderListing(const std::string& folderId) {
    if (folderId.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    m_listedFolders.erase(folderId);
    m_prefetchedAppFolders.erase(folderId);
    std::string prefix = folderId + "/";
    for (auto it = m_missingFiles.begin(); it != m_missingFiles.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            it = m_missingFiles.erase(it);
        } else {
            ++it;
        }
    }
}

void GoogleDriveProvider::RecordMissingFileChild(const std::string& parentId,
                                                 const std::string& name) {
    auto key = BuildChildCacheKey(parentId, name);
    if (key.empty()) return;
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    m_files.erase(key);
    m_missingFiles[key] = std::chrono::steady_clock::now();
}

bool GoogleDriveProvider::IsKnownMissingInListedFolder(const std::string& folderId,
                                                       const std::string& name,
                                                       bool isFolder) {
    if (folderId.empty() || name.empty()) return false;
    static constexpr auto kListingNegativeCacheTTL = std::chrono::seconds(60);
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto it = m_listedFolders.find(folderId);
    if (it == m_listedFolders.end()) return false;
    if (std::chrono::steady_clock::now() - it->second.listedAt >= kListingNegativeCacheTTL) {
        m_listedFolders.erase(it);
        return false;
    }
    auto key = BuildChildCacheKey(folderId, name);
    if (isFolder) {
        if (it->second.duplicateFolders.count(name) > 0) return false;
        return m_folders.count(key) == 0;
    }
    if (it->second.duplicateFiles.count(name) > 0) return false;
    return m_files.count(key) == 0;
}

bool GoogleDriveProvider::IsKnownEmptyFreshFolderChild(const std::string& folderId,
                                                       const std::string& name,
                                                       bool isFolder) {
    if (folderId.empty() || name.empty()) return false;
    static constexpr auto kFreshFolderTTL = std::chrono::seconds(60);
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto it = m_listedFolders.find(folderId);
    if (it == m_listedFolders.end() || !it->second.freshlyCreated) return false;
    if (std::chrono::steady_clock::now() - it->second.listedAt >= kFreshFolderTTL) {
        it->second.freshlyCreated = false;
        return false;
    }
    auto key = BuildChildCacheKey(folderId, name);
    if (isFolder) {
        if (it->second.duplicateFolders.count(name) > 0) return false;
        return m_folders.count(key) == 0;
    }
    if (it->second.duplicateFiles.count(name) > 0) return false;
    return m_files.count(key) == 0;
}

bool GoogleDriveProvider::TryGetUniqueCachedFileIdFromListedFolder(
    const std::string& parentId, const std::string& leafName, std::string& outFileId) {
    if (parentId.empty() || leafName.empty()) return false;
    static constexpr auto kListingTTL = std::chrono::seconds(60);
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto lit = m_listedFolders.find(parentId);
    if (lit == m_listedFolders.end()) return false;
    if (std::chrono::steady_clock::now() - lit->second.listedAt >= kListingTTL) {
        m_listedFolders.erase(lit);
        return false;
    }
    if (lit->second.duplicateFiles.count(leafName) > 0) return false;
    auto key = BuildChildCacheKey(parentId, leafName);
    auto fit = m_files.find(key);
    if (fit == m_files.end() || fit->second.empty()) return false;
    outFileId = fit->second;
    return true;
}

bool GoogleDriveProvider::TryGetCachedFolderListingForRateLimit(
    const std::string& folderId, std::vector<DriveFileInfo>& outItems) {
    if (folderId.empty()) return false;
    static constexpr auto kPartialWalkCacheTTL = std::chrono::seconds(45);
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto lit = m_listedFolders.find(folderId);
    if (lit == m_listedFolders.end() || !lit->second.hasItems) return false;
    if (std::chrono::steady_clock::now() - lit->second.listedAt >= kPartialWalkCacheTTL)
        return false;
    outItems = lit->second.items;
    return true;
}

bool GoogleDriveProvider::IsKnownMissingFile(const std::string& parentId,
                                             const std::string& name) {
    if (parentId.empty() || name.empty()) return false;
    if (IsKnownMissingInListedFolder(parentId, name, false)) return true;
    static constexpr auto kMissingFileTTL = std::chrono::seconds(60);
    auto key = BuildChildCacheKey(parentId, name);
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto it = m_missingFiles.find(key);
    if (it == m_missingFiles.end()) return false;
    if (std::chrono::steady_clock::now() - it->second < kMissingFileTTL) return true;
    m_missingFiles.erase(it);
    return false;
}

std::string GoogleDriveProvider::GetCachedFileId(const std::string& name,
                                                  const std::string& folderId) {
    auto key = BuildChildCacheKey(folderId, name);
    if (key.empty()) return {};
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    auto it = m_files.find(key);
    return it == m_files.end() ? std::string() : it->second;
}

void GoogleDriveProvider::InvalidateFolderById(const std::string& folderId) {
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    for (auto it = m_folders.begin(); it != m_folders.end(); ) {
        if (it->second == folderId) {
            LOG("[GDrive] Cache invalidate: %s -> %s", it->first.c_str(), it->second.c_str());
            it = m_folders.erase(it);
        } else {
            ++it;
        }
    }

    std::string prefix = folderId + "/";
    for (auto it = m_folders.begin(); it != m_folders.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            it = m_folders.erase(it);
        } else {
            ++it;
        }
    }

    for (auto it = m_files.begin(); it != m_files.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            m_metaContentCache.erase(it->second);
            it = m_files.erase(it);
            m_cacheDirty = true;
        } else {
            ++it;
        }
    }

    for (auto it = m_missingFiles.begin(); it != m_missingFiles.end(); ) {
        if (it->first.rfind(prefix, 0) == 0) {
            it = m_missingFiles.erase(it);
        } else {
            ++it;
        }
    }

    m_listedFolders.erase(folderId);
    m_prefetchedAppFolders.erase(folderId);
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::FindDriveFolderStatus(
    const std::string& name, const std::string& parentId, std::string* outId) {
    std::string q = "name='" + EscapeQuery(name) + "'"
                    " and mimeType='application/vnd.google-apps.folder'"
                    " and trashed=false";
    if (parentId.empty()) q += " and 'root' in parents";
    else q += " and '" + EscapeQuery(parentId) + "' in parents";

    auto r = ApiGet("/drive/v3/files?q=" + UrlEncode(q) +
                    "&fields=files(id,createdTime)&pageSize=10");
    if (r.status == 404 && !parentId.empty()) {
        InvalidateFolderById(parentId);
        return LookupStatus::Missing;
    }
    if (r.status != 200) return LookupStatus::Error;
    auto j = Json::Parse(r.body);
    auto& files = j["files"];
    if (files.size() == 0) {
        InvalidateFolderChild(parentId, name);
        return LookupStatus::Missing;
    }
    struct FolderCandidate {
        std::string id;
        std::string createdTime;
    };
    std::vector<FolderCandidate> candidates;
    candidates.reserve(files.size());
    for (size_t i = 0; i < files.size(); ++i) {
        candidates.push_back({files[i]["id"].str(), files[i]["createdTime"].str()});
    }
    std::sort(candidates.begin(), candidates.end(),
              [](const FolderCandidate& a, const FolderCandidate& b) {
                  return a.createdTime < b.createdTime;
              });
    if (candidates.size() > 1) {
        LOG("[GDrive] FindDriveFolderStatus '%s' parent=%s: found %zu results (T%zu)",
            name.c_str(), parentId.c_str(), candidates.size(),
            std::hash<std::thread::id>{}(std::this_thread::get_id()) % 10000);
        for (size_t i = 0; i < candidates.size(); ++i) {
            LOG("[GDrive]   [%zu] id=%s created=%s", i,
                candidates[i].id.c_str(), candidates[i].createdTime.c_str());
        }
    }
    // Keep the oldest folder (first by createdTime ascending)
    std::string keepId = candidates[0].id;
    // Merge duplicate folders (can appear from cross-machine eventual consistency).
    // Never delete: move children to kept folder, rename empty dup.
    // Defer cleanup when recently rate-limited to avoid compounding 403 storms.
    if (candidates.size() > 1) {
        if (WasRecentlyRateLimited()) {
            LOG("[GDrive] Deferring duplicate folder merge for '%s' (recent rate limit)",
                name.c_str());
        } else {
            for (size_t i = 1; i < candidates.size(); ++i) {
                const std::string& dupId = candidates[i].id;
                LOG("[GDrive] Merging duplicate folder '%s' (id=%s into %s)",
                    name.c_str(), dupId.c_str(), keepId.c_str());
                MergeDuplicateFolder(keepId, dupId, name, parentId);
            }
        }
    }
    CacheFolderChild(parentId, name, keepId);
    if (outId) *outId = keepId;
    return LookupStatus::Exists;
}

std::string GoogleDriveProvider::FindDriveFolder(const std::string& name,
                                                  const std::string& parentId) {
    std::string id;
    return FindDriveFolderStatus(name, parentId, &id) == LookupStatus::Exists ? id : std::string();
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::LookupRootFolder(std::string* outId) {
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find("root");
        if (it != m_folders.end()) {
            if (outId) *outId = it->second;
            return LookupStatus::Exists;
        }
    }

    std::string id;
    auto status = FindDriveFolderStatus("CloudRedirect", "", &id);
    if (status == LookupStatus::Exists) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders["root"] = id;
        if (outId) *outId = id;
    }
    return status;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::LookupAccountFolder(uint32_t accountId,
                                                                            std::string* outId) {
    static constexpr auto kNegativeCacheTTL = std::chrono::minutes(5);
    std::string key = "acct_" + std::to_string(accountId);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) {
            if (outId) *outId = it->second;
            return LookupStatus::Exists;
        }
        auto neg = m_missingFolders.find(key);
        if (neg != m_missingFolders.end()) {
            if (std::chrono::steady_clock::now() - neg->second < kNegativeCacheTTL)
                return LookupStatus::Missing;
            m_missingFolders.erase(neg);
        }
    }

    std::string rootId;
    auto rootStatus = LookupRootFolder(&rootId);
    if (rootStatus != LookupStatus::Exists) return rootStatus;

    std::string id;
    auto status = FindDriveFolderStatus(std::to_string(accountId), rootId, &id);
    if (status == LookupStatus::Exists) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders[key] = id;
        if (outId) *outId = id;
    } else if (status == LookupStatus::Missing) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_missingFolders[key] = std::chrono::steady_clock::now();
    }
    return status;
}

bool GoogleDriveProvider::PrefetchAccountApps(uint32_t accountId,
                                              const std::string& accountFolderId) {
    static constexpr auto kAccountPrefetchTTL = std::chrono::minutes(5);
    {
        std::lock_guard<std::mutex> pLock(m_prefetchMtx);
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            auto it = m_prefetchedAccounts.find(accountId);
            if (it != m_prefetchedAccounts.end() &&
                std::chrono::steady_clock::now() - it->second < kAccountPrefetchTTL) {
                return true;
            }
        }

        bool ok = false;
        auto items = ListFolder(accountFolderId, &ok);
        if (!ok) return false;

        std::unordered_map<std::string, size_t> folderCounts;
        for (const auto& item : items) {
            if (item.isFolder) ++folderCounts[item.name];
        }

        std::unordered_set<std::string> appFolderIds;
        std::string prefix = "app_" + std::to_string(accountId) + "_";
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            for (const auto& item : items) {
                if (!item.isFolder || folderCounts[item.name] != 1) continue;
                uint32_t parsedAppId = 0;
                auto r = std::from_chars(item.name.data(), item.name.data() + item.name.size(),
                                         parsedAppId);
                if (r.ec != std::errc{} || r.ptr != item.name.data() + item.name.size()) continue;
                std::string appKey = prefix + item.name;
                m_folders[appKey] = item.id;
                m_missingFolders.erase(appKey);
                appFolderIds.insert(item.id);
            }
            m_prefetchedAccounts[accountId] = std::chrono::steady_clock::now();
            m_persistedPrefetchedAccounts.insert(accountId);
            m_cacheDirty = true;
        }

        // Batch-prefetch all state.cloudredirect file IDs for discovered app folders
        // in one query so startup state fetches avoid per-app files.list calls.
        PrefetchAccountStateFiles(appFolderIds);
        EnsureChangesStartToken();
    }
    SaveIdCache(/*force=*/false);
    return true;
}

void GoogleDriveProvider::PrefetchAccountStateFiles(
    const std::unordered_set<std::string>& appFolderIds) {
    if (appFolderIds.empty() || WasRecentlyRateLimited()) return;

    size_t uncachedCount = 0;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        for (const auto& parentId : appFolderIds) {
            auto key = BuildChildCacheKey(parentId, "state.cloudredirect");
            if (!key.empty() && m_files.count(key) == 0) {
                ++uncachedCount;
            }
        }
    }
    if (uncachedCount < 2) return;

    std::string q = "name='state.cloudredirect'"
                    " and mimeType!='application/vnd.google-apps.folder'"
                    " and trashed=false";
    std::string baseUrl = "/drive/v3/files?q=" + UrlEncode(q) +
                          "&fields=nextPageToken,files(id,parents)&pageSize=200";
    std::string pageToken;

    std::unordered_map<std::string, std::string> stateByParent;
    std::unordered_map<std::string, size_t> countByParent;

    do {
        std::string url = baseUrl;
        if (!pageToken.empty()) url += "&pageToken=" + UrlEncode(pageToken);

        auto r = ApiGet(url);
        if (r.status != 200) return; // best-effort optimization

        auto j = Json::Parse(r.body);
        auto& files = j["files"];
        for (size_t i = 0; i < files.size(); ++i) {
            std::string fileId = files[i]["id"].str();
            auto& parents = files[i]["parents"];
            if (fileId.empty() || parents.size() == 0) continue;
            for (size_t p = 0; p < parents.size(); ++p) {
                std::string parentId = parents[p].str();
                if (appFolderIds.count(parentId) == 0) continue;
                ++countByParent[parentId];
                stateByParent[parentId] = fileId;
            }
        }
        pageToken = j["nextPageToken"].str();
    } while (!pageToken.empty());

    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
    for (const auto& parentId : appFolderIds) {
        auto key = BuildChildCacheKey(parentId, "state.cloudredirect");
        if (key.empty()) continue;
        auto cit = countByParent.find(parentId);
        if (cit == countByParent.end()) {
            m_files.erase(key);
            m_missingFiles[key] = now;
        } else if (cit->second == 1) {
            m_files[key] = stateByParent[parentId];
            m_missingFiles.erase(key);
        }
        // count > 1: leave duplicates uncached for FindFileInFolderStatus
    }
}

void GoogleDriveProvider::PrefetchAppFolder(const std::string& appFolderId) {
    if (appFolderId.empty()) return;
    static constexpr auto kAppPrefetchTTL = std::chrono::seconds(60);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_prefetchedAppFolders.find(appFolderId);
        if (it != m_prefetchedAppFolders.end() &&
            std::chrono::steady_clock::now() - it->second < kAppPrefetchTTL) {
            return;
        }
    }
    std::lock_guard<std::mutex> pLock(m_prefetchMtx);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_prefetchedAppFolders.find(appFolderId);
        if (it != m_prefetchedAppFolders.end() &&
            std::chrono::steady_clock::now() - it->second < kAppPrefetchTTL) {
            return;
        }
    }
    bool ok = false;
    (void)ListFolder(appFolderId, &ok);
    if (ok) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_prefetchedAppFolders[appFolderId] = std::chrono::steady_clock::now();
    }
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::LookupAppFolder(uint32_t accountId,
                                                                        uint32_t appId,
                                                                        std::string* outId) {
    static constexpr auto kNegativeCacheTTL = std::chrono::minutes(5);
    static constexpr auto kAccountPrefetchTTL = std::chrono::minutes(5);
    bool needInitialChangesSync = false;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        needInitialChangesSync = !m_cachePath.empty() && !m_changesToken.empty() && !m_changesSyncedOnce;
    }
    if (needInitialChangesSync) {
        EnsureChangesSynced();
    }

    std::string key = "app_" + std::to_string(accountId) + "_" + std::to_string(appId);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) {
            if (outId) *outId = it->second;
            return LookupStatus::Exists;
        }
        auto neg = m_missingFolders.find(key);
        if (neg != m_missingFolders.end()) {
            if (std::chrono::steady_clock::now() - neg->second < kNegativeCacheTTL)
                return LookupStatus::Missing;
            m_missingFolders.erase(neg); // expired
        }
        auto pit = m_prefetchedAccounts.find(accountId);
        if (pit != m_prefetchedAccounts.end() &&
            std::chrono::steady_clock::now() - pit->second < kAccountPrefetchTTL) {
            return LookupStatus::Missing;
        }
    }

    std::string accountFolder;
    auto accountStatus = LookupAccountFolder(accountId, &accountFolder);
    if (accountStatus != LookupStatus::Exists) return accountStatus;

    // One-shot listing of the account folder populates all unique app folder IDs
    // in a single query instead of issuing one files.list per app.
    if (PrefetchAccountApps(accountId, accountFolder)) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) {
            if (outId) *outId = it->second;
            return LookupStatus::Exists;
        }
        m_missingFolders[key] = std::chrono::steady_clock::now();
        return LookupStatus::Missing;
    }

    std::string id;
    auto status = FindDriveFolderStatus(std::to_string(appId), accountFolder, &id);
    if (status == LookupStatus::Exists) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders[key] = id;
        if (outId) *outId = id;
    } else if (status == LookupStatus::Missing) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_missingFolders[key] = std::chrono::steady_clock::now();
    }
    return status;
}

std::string GoogleDriveProvider::CreateDriveFolder(const std::string& name,
                                                    const std::string& parentId) {
    auto meta = Json::Object();
    meta.objVal["name"] = Json::String(name);
    meta.objVal["mimeType"] = Json::String("application/vnd.google-apps.folder");
    if (!parentId.empty()) {
        auto arr = Json::Array();
        arr.arrVal.push_back(Json::String(parentId));
        meta.objVal["parents"] = std::move(arr);
    }
    LOG("[GDrive] CreateFolder '%s' under parent=%s (T%zu)",
        name.c_str(), parentId.empty() ? "root" : parentId.c_str(),
        std::hash<std::thread::id>{}(std::this_thread::get_id()) % 10000);
    auto r = ApiRequest("POST", "/drive/v3/files?fields=id", Json::Stringify(meta));
    if (r.status < 200 || r.status >= 300) {
        LOG("[GDrive] CreateFolder '%s' failed: HTTP %d", name.c_str(), r.status);
        return {};
    }
    auto id = Json::Parse(r.body)["id"].str();
    if (!id.empty()) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        ListedFolderInfo freshInfo;
        freshInfo.listedAt = std::chrono::steady_clock::now();
        freshInfo.freshlyCreated = true;
        freshInfo.hasItems = true;
        m_listedFolders[id] = std::move(freshInfo);
        if (!parentId.empty()) {
            auto childKey = BuildChildCacheKey(parentId, name);
            if (!childKey.empty()) {
                m_folders[childKey] = id;
                m_cacheDirty = true;
            }
            auto pit = m_listedFolders.find(parentId);
            if (pit != m_listedFolders.end()) {
                pit->second.hasItems = false;
                pit->second.items.clear();
            }
        }
    }
    LOG("[GDrive] CreateFolder '%s' -> %s (HTTP %d)", name.c_str(), id.c_str(), r.status);
    return id;
}

std::string GoogleDriveProvider::GetRootFolder() {
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find("root");
        if (it != m_folders.end()) return it->second;
    }
    std::string id;
    auto status = LookupRootFolder(&id);
    if (status == LookupStatus::Exists) {
        if (!id.empty()) {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_folders["root"] = id;
        }
        return id;
    }
    if (status == LookupStatus::Error) return {};
    // Serialize folder creation to prevent duplicate folders from concurrent workers
    std::lock_guard<std::recursive_mutex> createLock(m_folderCreateMtx);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find("root");
        if (it != m_folders.end()) return it->second;
    }
    id = CreateDriveFolder("CloudRedirect", "");
    if (!id.empty()) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders["root"] = id;
    }
    return id;
}

std::string GoogleDriveProvider::GetAccountFolder(uint32_t accountId) {
    std::string key = "acct_" + std::to_string(accountId);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) return it->second;
    }
    std::string id;
    auto status = LookupAccountFolder(accountId, &id);
    if (status == LookupStatus::Exists) {
        if (!id.empty()) {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_folders[key] = id;
        }
        return id;
    }
    if (status == LookupStatus::Error) return {};
    // Serialize folder creation to prevent duplicate folders from concurrent workers
    std::lock_guard<std::recursive_mutex> createLock(m_folderCreateMtx);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) return it->second;
    }
    auto root = GetRootFolder();
    if (root.empty()) return {};
    std::string name = std::to_string(accountId);
    id = CreateDriveFolder(name, root);
    if (!id.empty()) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders[key] = id;
        m_missingFolders.erase(key);
    }
    return id;
}

std::string GoogleDriveProvider::GetAppFolder(uint32_t accountId, uint32_t appId) {
    std::string key = "app_" + std::to_string(accountId) + "_" + std::to_string(appId);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) return it->second;
    }
    std::string id;
    auto status = LookupAppFolder(accountId, appId, &id);
    if (status == LookupStatus::Exists) {
        if (!id.empty()) {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_folders[key] = id;
        }
        return id;
    }
    if (status == LookupStatus::Error) return {};
    // Serialize folder creation to prevent duplicate folders from concurrent workers
    std::lock_guard<std::recursive_mutex> createLock(m_folderCreateMtx);
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find(key);
        if (it != m_folders.end()) return it->second;
    }
    auto acctFolder = GetAccountFolder(accountId);
    if (acctFolder.empty()) return {};
    std::string name = std::to_string(appId);
    id = CreateDriveFolder(name, acctFolder);
    if (!id.empty()) {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders[key] = id;
        m_missingFolders.erase(key);
    }
    return id;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::ResolveSubfolders(
    const std::string& parentId, const std::string& relDir, std::string* outId, bool create) {
    if (relDir.empty()) {
        if (outId) *outId = parentId;
        return LookupStatus::Exists;
    }

    // Hold the creation mutex only during CreateDriveFolder; FindDriveFolder (network
    // I/O) runs unlocked so threads can resolve existing folders concurrently.
    std::unique_lock<std::recursive_mutex> createLock(m_folderCreateMtx, std::defer_lock);

    std::string current = parentId;
    size_t start = 0;
    while (start < relDir.size()) {
        size_t slash = relDir.find('/', start);
        std::string seg = (slash != std::string::npos) ?
            relDir.substr(start, slash - start) : relDir.substr(start);
        if (!seg.empty()) {
            std::string cacheKey = BuildChildCacheKey(current, seg);

            {
                std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                auto it = m_folders.find(cacheKey);
                if (it != m_folders.end()) {
                    current = it->second;
                    start = (slash != std::string::npos) ? slash + 1 : relDir.size();
                    continue;
                }
            }

            if (!create && IsKnownMissingInListedFolder(current, seg, true)) {
                return LookupStatus::Missing;
            }

            std::string id;
            LookupStatus status;
            if (create && IsKnownEmptyFreshFolderChild(current, seg, /*isFolder=*/true)) {
                status = LookupStatus::Missing;
            } else {
                status = FindDriveFolderStatus(seg, current, &id);
            }
            if (status == LookupStatus::Error) return LookupStatus::Error;
            if (status == LookupStatus::Missing) {
                if (!create) return LookupStatus::Missing;
                if (!createLock.owns_lock()) createLock.lock();
                // Re-check cache after acquiring the creation lock.
                {
                    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                    auto it = m_folders.find(cacheKey);
                    if (it != m_folders.end()) {
                        current = it->second;
                        start = (slash != std::string::npos) ? slash + 1 : relDir.size();
                        continue;
                    }
                }
                id = CreateDriveFolder(seg, current);
            }
            if (id.empty()) return LookupStatus::Error;

            {
                std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                m_folders[cacheKey] = id;
                current = id;
            }
        }
        start = (slash != std::string::npos) ? slash + 1 : relDir.size();
    }
    if (outId) *outId = current;
    return LookupStatus::Exists;
}

std::vector<GoogleDriveProvider::DriveFileInfo>
GoogleDriveProvider::ListFolder(const std::string& folderId, bool* ok) {
    std::vector<DriveFileInfo> result;
    if (ok) *ok = false;

    std::string q = "'" + EscapeQuery(folderId) + "' in parents and trashed=false";
    std::string baseUrl = "/drive/v3/files?q=" + UrlEncode(q) +
        "&fields=nextPageToken,files(id,name,mimeType,modifiedTime,size)&pageSize=200";
    std::string pageToken;
    bool firstPage = true;

    do {
        std::string url = baseUrl;
        if (!pageToken.empty())
            url += "&pageToken=" + UrlEncode(pageToken);

        auto r = ApiGet(url);
        if (r.status == 404) {
            InvalidateFolderById(folderId);
            // First-page 404 = empty listing. Mid-pagination 404 means the
            // folder vanished between pages; partial result is unsafe to
            // mark complete, so report failure.
            if (firstPage) {
                if (ok) *ok = true;
            } else {
                LOG("[GDrive] ListFolder %s: mid-pagination 404; folder removed "
                    "between pages, reporting listing failure", folderId.c_str());
                // *ok remains false
            }
            return result;
        }
        if (r.status != 200) return result;
        firstPage = false;

        auto j = Json::Parse(r.body);
        auto& files = j["files"];
        for (size_t i = 0; i < files.size(); ++i) {
            DriveFileInfo df;
            df.id = files[i]["id"].str();
            df.name = files[i]["name"].str();
            df.modifiedTime = Iso8601ToUnix(files[i]["modifiedTime"].str());
            auto sizeStr = files[i]["size"].str();
            df.size = sizeStr.empty() ? 0 : strtoll(sizeStr.c_str(), nullptr, 10);
            df.isFolder = files[i]["mimeType"].str() == "application/vnd.google-apps.folder";
            result.push_back(std::move(df));
        }

        pageToken = j["nextPageToken"].str();
    } while (!pageToken.empty());

    std::unordered_map<std::string, size_t> fileCounts;
    std::unordered_map<std::string, size_t> folderCounts;
    fileCounts.reserve(result.size());
    for (const auto& item : result) {
        if (item.isFolder) ++folderCounts[item.name];
        else ++fileCounts[item.name];
    }
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        InvalidateFilesInFolder(folderId);
        ListedFolderInfo listedInfo;
        listedInfo.listedAt = std::chrono::steady_clock::now();
        listedInfo.hasItems = true;
        listedInfo.items = result;
        for (const auto& [name, count] : fileCounts) {
            if (count > 1) listedInfo.duplicateFiles.insert(name);
        }
        for (const auto& [name, count] : folderCounts) {
            if (count > 1) listedInfo.duplicateFolders.insert(name);
        }
        for (const auto& item : result) {
            auto key = BuildChildCacheKey(folderId, item.name);
            if (key.empty()) continue;
            if (item.isFolder) {
                if (folderCounts[item.name] == 1) m_folders[key] = item.id;
            } else {
                if (fileCounts[item.name] == 1) m_files[key] = item.id;
            }
        }
        m_listedFolders[folderId] = std::move(listedInfo);
    }

    if (ok) *ok = true;
    return result;
}

static constexpr int MAX_RECURSION_DEPTH = 32;

bool GoogleDriveProvider::ListRecursive(const std::string& folderId, const std::string& prefix,
                                          std::vector<RemoteFile>& out,
                                          bool* outComplete, int depth) {
    if (depth >= MAX_RECURSION_DEPTH) {
        LOG("[GDrive] ListRecursive: max depth %d reached at %s, stopping",
            MAX_RECURSION_DEPTH, prefix.c_str());
        // Cap reached: not an error, but mark incomplete so destructive
        // prunes are suppressed.
        if (outComplete) *outComplete = false;
        return true;
    }
    bool ok = false;
    std::vector<DriveFileInfo> items;
    if (WasRecentlyRateLimited(120) &&
        TryGetCachedFolderListingForRateLimit(folderId, items)) {
        ok = true;
    } else {
        items = ListFolder(folderId, &ok);
    }
    if (!ok) return false;
    for (auto& item : items) {
        std::string path = prefix.empty() ? item.name : prefix + "/" + item.name;
        if (item.isFolder) {
            if (!ListRecursive(item.id, path, out, outComplete, depth + 1)) return false;
        } else {
            out.push_back({item.id, path, item.modifiedTime, item.size});
        }
    }
    return true;
}

GoogleDriveProvider::DownloadStatus
GoogleDriveProvider::DownloadFileByIdStatus(const std::string& fileId,
                                              std::vector<uint8_t>& outData) {
    auto r = ApiGet("/drive/v3/files/" + fileId + "?alt=media");
    if (r.status == 200) {
        outData.assign(r.body.begin(), r.body.end());
        return DownloadStatus::Ok;
    }
    if (r.status == 404) {
        return DownloadStatus::NotFound;
    }
    LOG("[GDrive] DownloadFileById: HTTP %d", r.status);
    return DownloadStatus::Error;
}

std::optional<std::vector<uint8_t>>
GoogleDriveProvider::DownloadFileById(const std::string& fileId) {
    std::vector<uint8_t> data;
    if (DownloadFileByIdStatus(fileId, data) != DownloadStatus::Ok) {
        return std::nullopt;
    }
    return data;
}

std::vector<ICloudProvider::SearchHit>
GoogleDriveProvider::SearchByName(const std::string& filename, bool* outSupported) {
    if (outSupported) *outSupported = true;
    std::vector<SearchHit> hits;

    // Per-folder-id name resolution with a tiny local cache (account/app
    // folders repeat across hits). Returns "" on failure.
    std::unordered_map<std::string, std::pair<std::string, std::string>> folderInfo; // id -> {name, parentId}
    auto getFolder = [&](const std::string& id) -> std::pair<std::string, std::string> {
        auto it = folderInfo.find(id);
        if (it != folderInfo.end()) return it->second;
        auto r = ApiGet("/drive/v3/files/" + id + "?fields=name,parents");
        std::pair<std::string, std::string> info;
        if (r.status == 200) {
            auto j = Json::Parse(r.body);
            info.first = j["name"].str();
            auto& parents = j["parents"];
            if (parents.size() > 0) info.second = parents[(size_t)0].str();
        }
        folderInfo[id] = info;
        return info;
    };

    // Global search for the exact filename.
    std::string q = "name='" + EscapeQuery(filename) + "'"
                    " and mimeType!='application/vnd.google-apps.folder'"
                    " and trashed=false";
    std::string baseUrl = "/drive/v3/files?q=" + UrlEncode(q) +
        "&fields=nextPageToken,files(id,name,parents)&pageSize=1000";
    std::string pageToken;

    do {
        std::string url = baseUrl;
        if (!pageToken.empty()) url += "&pageToken=" + UrlEncode(pageToken);

        auto r = ApiGet(url);
        if (r.status != 200) {
            LOG("[GDrive] SearchByName('%s'): HTTP %d", filename.c_str(), r.status);
            if (hits.empty() && outSupported) *outSupported = (r.status == 404);
            return hits;
        }

        auto j = Json::Parse(r.body);
        auto& files = j["files"];
        for (size_t i = 0; i < files.size(); ++i) {
            std::string fileId = files[i]["id"].str();
            auto& parents = files[i]["parents"];
            if (parents.size() == 0) continue;

            // parent = appId folder, grandparent = accountId folder.
            std::string appFolderId = parents[(size_t)0].str();
            auto appInfo = getFolder(appFolderId);          // {appId, accountFolderId}
            if (appInfo.first.empty() || appInfo.second.empty()) continue;
            auto acctInfo = getFolder(appInfo.second);      // {accountId, rootFolderId}
            if (acctInfo.first.empty()) continue;

            // Only accept numeric account/app folder names (our layout).
            bool ok = !appInfo.first.empty() && !acctInfo.first.empty();
            for (char c : appInfo.first)  if (c < '0' || c > '9') { ok = false; break; }
            for (char c : acctInfo.first) if (c < '0' || c > '9') { ok = false; break; }
            if (!ok) continue;

            auto content = DownloadFileById(fileId);
            if (!content || content->empty()) continue;

            SearchHit hit;
            hit.path = acctInfo.first + "/" + appInfo.first + "/" + filename;
            hit.content = std::move(*content);
            hits.push_back(std::move(hit));
        }

        pageToken = j["nextPageToken"].str();
    } while (!pageToken.empty());

    LOG("[GDrive] SearchByName('%s'): %zu match(es)", filename.c_str(), hits.size());
    return hits;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::FindFileInFolderStatus(
    const std::string& name, const std::string& folderId, std::string* outId) {
    std::string q = "name='" + EscapeQuery(name) + "'"
                    " and '" + EscapeQuery(folderId) + "' in parents"
                    " and mimeType!='application/vnd.google-apps.folder'"
                    " and trashed=false";
    auto r = ApiGet("/drive/v3/files?q=" + UrlEncode(q) +
                    "&fields=files(id,modifiedTime)&pageSize=10");
    if (r.status == 404) {
        InvalidateFolderById(folderId);
        return LookupStatus::Missing;
    }
    if (r.status != 200) return LookupStatus::Error;
    auto j = Json::Parse(r.body);
    auto& files = j["files"];
    if (files.size() == 0) {
        RecordMissingFileChild(folderId, name);
        return LookupStatus::Missing;
    }
    struct FileCandidate {
        std::string id;
        std::string modifiedTime;
    };
    std::vector<FileCandidate> candidates;
    candidates.reserve(files.size());
    for (size_t i = 0; i < files.size(); ++i) {
        candidates.push_back({files[i]["id"].str(), files[i]["modifiedTime"].str()});
    }
    std::sort(candidates.begin(), candidates.end(),
              [](const FileCandidate& a, const FileCandidate& b) {
                  return a.modifiedTime > b.modifiedTime;
              });
    // Keep the most recently modified file (newest data wins in cross-PC races)
    std::string keepId = candidates[0].id;
    if (candidates.size() > 1) {
        if (WasRecentlyRateLimited()) {
            LOG("[GDrive] Deferring duplicate file cleanup for '%s' (recent rate limit)",
                name.c_str());
        } else {
            LOG("[GDrive] Duplicate file '%s' in folder %s (%zu copies); keeping newest id=%s, deleting rest",
                name.c_str(), folderId.c_str(), candidates.size(), keepId.c_str());
            for (size_t i = 1; i < candidates.size(); ++i) {
                const std::string& dupId = candidates[i].id;
                if (!DeleteById(dupId)) {
                    LOG("[GDrive] WARNING: failed to delete duplicate file %s", dupId.c_str());
                }
            }
        }
    }
    CacheFileChild(folderId, name, keepId);
    if (outId) *outId = keepId;
    return LookupStatus::Exists;
}

GoogleDriveProvider::DuplicateFileIdsResult GoogleDriveProvider::FindDuplicateFileIdsInFolder(
    const std::string& name, const std::string& folderId) {
    DuplicateFileIdsResult result;

    std::string q = "name='" + EscapeQuery(name) + "'"
                    " and '" + EscapeQuery(folderId) + "' in parents"
                    " and mimeType!='application/vnd.google-apps.folder'"
                    " and trashed=false";
    auto r = ApiGet("/drive/v3/files?q=" + UrlEncode(q) +
                    "&fields=files(id,modifiedTime)&pageSize=100");
    if (r.status == 404) {
        InvalidateFolderById(folderId);
        result.ok = true;
        return result;
    }
    if (r.status != 200) return result;

    auto j = Json::Parse(r.body);
    auto& files = j["files"];
    struct DupCandidate {
        std::string id;
        std::string modifiedTime;
    };
    std::vector<DupCandidate> candidates;
    candidates.reserve(files.size());
    for (size_t i = 0; i < files.size(); ++i) {
        candidates.push_back({files[i]["id"].str(), files[i]["modifiedTime"].str()});
    }
    std::sort(candidates.begin(), candidates.end(),
              [](const DupCandidate& a, const DupCandidate& b) {
                  return a.modifiedTime > b.modifiedTime;
              });
    result.ids.reserve(candidates.size());
    for (auto& c : candidates) {
        result.ids.push_back(std::move(c.id));
    }
    result.ok = true;
    return result;
}

std::string GoogleDriveProvider::FindFileInFolder(const std::string& name,
                                                   const std::string& folderId) {
    std::string id;
    return FindFileInFolderStatus(name, folderId, &id) == LookupStatus::Exists ? id : std::string();
}

GoogleDriveProvider::UploadStatus GoogleDriveProvider::UploadOrUpdate(
    const std::string& name, const std::string& folderId,
    const uint8_t* data, size_t len, int64_t timestamp,
    const std::string& existingId) {
    auto token = GetAccessToken();
    if (token.empty()) return UploadStatus::Error;

    // metadata JSON
    auto meta = Json::Object();
    meta.objVal["name"] = Json::String(name);
    if (timestamp > 0)
        meta.objVal["modifiedTime"] = Json::String(UnixToIso8601(timestamp));
    if (existingId.empty()) {
        auto arr = Json::Array();
        arr.arrVal.push_back(Json::String(folderId));
        meta.objVal["parents"] = std::move(arr);
    }
    std::string metaJson = Json::Stringify(meta);

    // Google Drive API limits simple/multipart upload to 5 MB.
    // Use resumable upload for larger files.
    static constexpr size_t kResumableThreshold = 5 * 1024 * 1024;
    if (len > kResumableThreshold) {
        auto status = ResumableUpload(name, folderId, data, len, metaJson, existingId);
        if (status != UploadStatus::Error) return status;
        // Resumable failed; don't fall through to multipart since it will
        // also fail for files over 5 MB.
        return UploadStatus::Error;
    }

    // multipart body with random boundary (files <= 5 MB)
    char randHex[33];
    {
        uint8_t randBytes[16];
#ifdef _WIN32
        BCryptGenRandom(NULL, randBytes, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#else
        std::ifstream urandom("/dev/urandom", std::ios::binary);
        if (urandom) {
            urandom.read(reinterpret_cast<char*>(randBytes), 16);
        } else {
            auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
            std::mt19937 rng(static_cast<unsigned>(seed ^ reinterpret_cast<uintptr_t>(&meta)));
            for (int i = 0; i < 16; i++)
                randBytes[i] = (uint8_t)(rng() & 0xFF);
        }
#endif
        for (int i = 0; i < 16; i++)
            snprintf(randHex + i * 2, 3, "%02x", randBytes[i]);
    }
    std::string boundary = std::string("cr_") + randHex;
    std::string body;
    body.reserve(metaJson.size() + len + 256);
    body += "--"; body += boundary; body += "\r\n";
    body += "Content-Type: application/json; charset=UTF-8\r\n\r\n";
    body += metaJson;
    body += "\r\n--"; body += boundary; body += "\r\n";
    body += "Content-Type: application/octet-stream\r\n\r\n";
    body.append((const char*)data, len);
    body += "\r\n--"; body += boundary; body += "--\r\n";

    std::string path;
    const char* method;
    if (existingId.empty()) {
        path = "/upload/drive/v3/files?uploadType=multipart&fields=id,md5Checksum";
        method = "POST";
    } else {
        path = "/upload/drive/v3/files/" + existingId + "?uploadType=multipart&fields=id,md5Checksum";
        method = "PATCH";
    }

    std::vector<std::string> uploadHdrs = {
        "Authorization: Bearer " + token,
        std::string("Content-Type: multipart/related; boundary=") + boundary};

    HttpResp r;
    static thread_local std::mt19937 rng{std::random_device{}()};
    static constexpr int kRateLimitMultipliers[] = {1, 3, 7, 15};
    bool lastAttemptRateLimited = false;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (IsShuttingDown()) return UploadStatus::Error;
        if (attempt > 0) {
            int unit = BackoffUnitMs();
            int mult = lastAttemptRateLimited
                           ? kRateLimitMultipliers[(std::min)(attempt - 1, 3)]
                           : (1 << (attempt - 1));
            int baseMs = unit * mult; // RL: 1s, 3s, 7s, 15s; timeout: 1s, 2s, 4s, 8s
            int jitter = (baseMs > 1) ? std::uniform_int_distribution<int>(0, baseMs / 2)(rng) : 0;
            int delayMs = baseMs + jitter;
            if (delayMs > 0) {
                LOG("[GDrive] Upload backoff attempt %d, waiting %dms", attempt + 1, delayMs);
                if (!SleepInterruptible(delayMs)) return UploadStatus::Error;
            }
            token = GetAccessToken();
            if (token.empty()) return UploadStatus::Error;
            uploadHdrs[0] = "Authorization: Bearer " + token;
        }
        ThrottleApiCall();
        if (IsShuttingDown()) return UploadStatus::Error;
        {
            auto slot = AcquireRequestSlot();
            if (MaxConcurrentRequests() > 0 && IsShuttingDown()) return UploadStatus::Error;
            r = Request(method, "www.googleapis.com", path, body, uploadHdrs);
        }
        bool rateLimited = IsRateLimited(r.status, r.body);
        bool timedOut = (r.status == 0);
        if (!rateLimited && !timedOut) {
            if (r.status >= 200 && r.status < 300)
                RecordApiSuccess();
            break;
        }
        lastAttemptRateLimited = rateLimited;
        if (rateLimited)
            RecordRateLimit(r);
        LOG("[GDrive] Upload %s (attempt %d, HTTP %d)",
            rateLimited ? "rate limited" : "timeout", attempt + 1, r.status);
    }

    if (r.status == 404 && !existingId.empty()) {
        InvalidateFileChild(folderId, name);
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_metaContentCache.erase(existingId);
            m_cacheDirty = true;
        }
        return UploadStatus::MissingTarget;
    }
    if (r.status < 200 || r.status >= 300) {
        LOG("[GDrive] Upload '%s' failed: HTTP %d", name.c_str(), r.status);
        return UploadStatus::Error;
    }
    auto uploadJson = Json::Parse(r.body);
    auto uploadedId = uploadJson["id"].str();
    auto uploadedMd5 = uploadJson["md5Checksum"].str();
    std::string finalId = !uploadedId.empty() ? uploadedId : existingId;
    if (!finalId.empty()) {
        CacheFileChild(folderId, name, finalId);
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            auto lit = m_listedFolders.find(folderId);
            if (lit != m_listedFolders.end()) {
                lit->second.hasItems = false;
                lit->second.items.clear();
            }
            if (IsCacheableMetadata(name, data, len) && !m_changesToken.empty()) {
                std::string finalMd5 = !uploadedMd5.empty()
                                           ? std::move(uploadedMd5)
                                           : ComputeMd5Hex(data, len);
                m_metaContentCache[finalId] = {
                    std::string(reinterpret_cast<const char*>(data), len),
                    std::move(finalMd5)
                };
            } else {
                m_metaContentCache.erase(finalId);
            }
            m_cacheDirty = true;
        }
        SaveIdCache(/*force=*/false);
    }
    return UploadStatus::Success;
}

GoogleDriveProvider::UploadStatus GoogleDriveProvider::ResumableUpload(
    const std::string& name, const std::string& folderId,
    const uint8_t* data, size_t len, const std::string& metaJson,
    const std::string& existingId) {
    // Step 1: Initiate resumable upload session.
    // POST (create) or PATCH (update) with metadata → server returns session URI
    // in the Location header.
    auto token = GetAccessToken();
    if (token.empty()) return UploadStatus::Error;

    std::string initPath;
    const char* method;
    if (existingId.empty()) {
        initPath = "/upload/drive/v3/files?uploadType=resumable&fields=id,md5Checksum";
        method = "POST";
    } else {
        initPath = "/upload/drive/v3/files/" + existingId + "?uploadType=resumable&fields=id,md5Checksum";
        method = "PATCH";
    }

    std::vector<std::string> initHdrs = {
        "Authorization: Bearer " + token,
        "Content-Type: application/json; charset=UTF-8",
        "X-Upload-Content-Type: application/octet-stream",
        "X-Upload-Content-Length: " + std::to_string(len)
    };

    static constexpr int kRateLimitMultipliers[] = {1, 3, 7, 15};
    static thread_local std::mt19937 rng{std::random_device{}()};
    auto computeBackoffMs = [&](int attempt, bool wasRateLimited) -> int {
        int unit = BackoffUnitMs();
        int mult = wasRateLimited
                       ? kRateLimitMultipliers[(std::min)(attempt - 1, 3)]
                       : (1 << (attempt - 1));
        int baseMs = unit * mult;
        int jitter = (baseMs > 1) ? std::uniform_int_distribution<int>(0, baseMs / 2)(rng) : 0;
        return baseMs + jitter;
    };

    HttpResp initResp;
    bool initRateLimited = false;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (IsShuttingDown()) return UploadStatus::Error;
        if (attempt > 0) {
            int delayMs = computeBackoffMs(attempt, initRateLimited);
            if (delayMs > 0 && !SleepInterruptible(delayMs)) return UploadStatus::Error;
            token = GetAccessToken();
            if (token.empty()) return UploadStatus::Error;
            initHdrs[0] = "Authorization: Bearer " + token;
        }
        ThrottleApiCall();
        if (IsShuttingDown()) return UploadStatus::Error;
        {
            auto slot = AcquireRequestSlot();
            if (MaxConcurrentRequests() > 0 && IsShuttingDown()) return UploadStatus::Error;
            initResp = Request(method, "www.googleapis.com", initPath, metaJson, initHdrs);
        }
        if (!IsRateLimited(initResp.status, initResp.body)) {
            if (initResp.status >= 200 && initResp.status < 300)
                RecordApiSuccess();
            break;
        }
        initRateLimited = true;
        RecordRateLimit(initResp);
        LOG("[GDrive] Rate limited (resumable init attempt %d), backing off",
            attempt + 1);
    }

    if (initResp.status == 404 && !existingId.empty()) {
        InvalidateFileChild(folderId, name);
        return UploadStatus::MissingTarget;
    }
    if (initResp.status < 200 || initResp.status >= 300) {
        LOG("[GDrive] Resumable init '%s' failed: HTTP %d", name.c_str(), initResp.status);
        return UploadStatus::Error;
    }

    std::string sessionUrl = initResp.location;
    if (sessionUrl.empty() || sessionUrl.find("https://") != 0) {
        LOG("[GDrive] Resumable init '%s': missing or invalid Location header", name.c_str());
        return UploadStatus::Error;
    }

    // Step 2: Upload data in a single PUT to the session URI.
    // Google streams data as it arrives, so the response comes quickly after
    // the final byte is received (no multipart parsing delay).
    std::string dataBody((const char*)data, len);
    std::vector<std::string> dataHdrs = {
        "Content-Length: " + std::to_string(len),
        "Content-Type: application/octet-stream"
    };

    HttpResp dataResp;
    bool dataRateLimited = false;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (IsShuttingDown()) return UploadStatus::Error;
        if (attempt > 0) {
            int delayMs = computeBackoffMs(attempt, dataRateLimited);
            if (delayMs > 0 && !SleepInterruptible(delayMs)) return UploadStatus::Error;
        }
        ThrottleApiCall();
        if (IsShuttingDown()) return UploadStatus::Error;
        {
            auto slot = AcquireRequestSlot();
            if (MaxConcurrentRequests() > 0 && IsShuttingDown()) return UploadStatus::Error;
            dataResp = RequestUrl("PUT", sessionUrl, dataBody, dataHdrs);
        }
        if (dataResp.status == 200 || dataResp.status == 201) {
            RecordApiSuccess();
            break;
        }
        bool rateLimited = IsRateLimited(dataResp.status, dataResp.body);
        dataRateLimited = rateLimited;
        if (rateLimited) RecordRateLimit(dataResp);
        if (!rateLimited && dataResp.status != 0 && dataResp.status != 503) break;
        LOG("[GDrive] Resumable upload '%s' retry %d (HTTP %d)",
            name.c_str(), attempt + 1, dataResp.status);
    }

    if (dataResp.status == 404 && !existingId.empty()) {
        InvalidateFileChild(folderId, name);
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_metaContentCache.erase(existingId);
            m_cacheDirty = true;
        }
        return UploadStatus::MissingTarget;
    }
    if (dataResp.status < 200 || dataResp.status >= 300) {
        LOG("[GDrive] Resumable upload '%s' failed: HTTP %d", name.c_str(), dataResp.status);
        return UploadStatus::Error;
    }

    auto uploadJson = Json::Parse(dataResp.body);
    auto uploadedId = uploadJson["id"].str();
    auto uploadedMd5 = uploadJson["md5Checksum"].str();
    std::string finalId = !uploadedId.empty() ? uploadedId : existingId;
    if (!finalId.empty()) {
        CacheFileChild(folderId, name, finalId);
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            auto lit = m_listedFolders.find(folderId);
            if (lit != m_listedFolders.end()) {
                lit->second.hasItems = false;
                lit->second.items.clear();
            }
            if (IsCacheableMetadata(name, data, len) && !m_changesToken.empty()) {
                std::string finalMd5 = !uploadedMd5.empty()
                                           ? std::move(uploadedMd5)
                                           : ComputeMd5Hex(data, len);
                m_metaContentCache[finalId] = {
                    std::string(reinterpret_cast<const char*>(data), len),
                    std::move(finalMd5)
                };
            } else {
                m_metaContentCache.erase(finalId);
            }
            m_cacheDirty = true;
        }
        SaveIdCache(/*force=*/false);
    }
    return UploadStatus::Success;
}

bool GoogleDriveProvider::MoveFileToFolder(const std::string& fileId,
                                            const std::string& oldParentId,
                                            const std::string& newParentId) {
    std::string path = "/drive/v3/files/" + fileId +
        "?addParents=" + UrlEncode(newParentId) +
        "&removeParents=" + UrlEncode(oldParentId) +
        "&fields=id";
    auto r = ApiRequest("PATCH", path, "", "application/json");
    return r.status >= 200 && r.status < 300;
}

bool GoogleDriveProvider::RenameDriveItem(const std::string& itemId, const std::string& newName) {
    auto obj = Json::Object();
    obj.objVal["name"] = Json::String(newName);
    std::string body = Json::Stringify(obj);
    auto r = ApiRequest("PATCH", "/drive/v3/files/" + itemId + "?fields=id",
                        body, "application/json");
    return r.status >= 200 && r.status < 300;
}

void GoogleDriveProvider::MergeDuplicateFolder(const std::string& keepId,
                                                const std::string& dupId,
                                                const std::string& folderName,
                                                const std::string& parentId) {
    // Move all children from the duplicate folder into the kept folder,
    // then rename the (now-empty) dup so it won't match future queries.
    // Never delete folders — a partial move must not lose files.
    bool listOk = false;
    auto children = ListFolder(dupId, &listOk);
    if (!listOk) {
        LOG("[GDrive] MergeDuplicateFolder: failed to list dup folder %s; skipping merge",
            dupId.c_str());
        return;
    }

    int moved = 0;
    for (const auto& child : children) {
        if (MoveFileToFolder(child.id, dupId, keepId)) {
            ++moved;
        } else {
            LOG("[GDrive] MergeDuplicateFolder: failed to move %s (%s) from %s to %s",
                child.name.c_str(), child.id.c_str(), dupId.c_str(), keepId.c_str());
        }
    }

    // Rename the empty dup to prevent future folder-name queries from matching it.
    char dateBuf[32];
    time_t now = time(nullptr);
    struct tm tm;
#ifdef _WIN32
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    strftime(dateBuf, sizeof(dateBuf), "%Y%m%d%H%M%S", &tm);
    std::string newName = folderName + "_dup_" + dateBuf;
    if (!RenameDriveItem(dupId, newName)) {
        LOG("[GDrive] MergeDuplicateFolder: rename of %s failed; folder may re-match on next lookup",
            dupId.c_str());
    }

    InvalidateFolderChild(parentId, folderName);
    LOG("[GDrive] MergeDuplicateFolder: merged %d/%zu children from %s into %s",
        moved, children.size(), dupId.c_str(), keepId.c_str());
}

bool GoogleDriveProvider::DeleteById(const std::string& fileId) {
    auto r = ApiRequest("DELETE", "/drive/v3/files/" + fileId, "", "");
    if (r.status == 404) {
        LOG("[GDrive] DeleteById %s: already gone (HTTP 404)", fileId.c_str());
        return true;
    }
    if (r.status < 200 || r.status >= 300) {
        LOG("[GDrive] DeleteById %s: HTTP %d body=%s",
            fileId.c_str(), r.status, r.body.substr(0, 200).c_str());
    }
    return r.status >= 200 && r.status < 300;
}

GoogleDriveProvider::LookupStatus GoogleDriveProvider::ResolvePath(uint32_t accountId, uint32_t appId,
                                                                    const std::string& filename,
                                                                    std::string& outParentId,
                                                                    std::string& outLeafName,
                                                                    bool create) {
    std::string appFolder;
    LookupStatus appStatus;
    if (create) {
        appFolder = GetAppFolder(accountId, appId);
        appStatus = appFolder.empty() ? LookupStatus::Error : LookupStatus::Exists;
    } else {
        appStatus = LookupAppFolder(accountId, appId, &appFolder);
    }
    if (appStatus != LookupStatus::Exists) return appStatus;

    size_t lastSlash = filename.rfind('/');
    std::string dirPart = (lastSlash != std::string::npos) ? filename.substr(0, lastSlash) : "";
    outLeafName = (lastSlash != std::string::npos) ? filename.substr(lastSlash + 1) : filename;

    // Only list the app folder when the requested file or first subfolder is not
    // already cached (e.g., already populated by PrefetchAccountStateFiles).
    bool needAppPrefetch = false;
    if (dirPart.empty()) {
        needAppPrefetch = GetCachedFileId(outLeafName, appFolder).empty() &&
                          !IsKnownMissingFile(appFolder, outLeafName);
    } else {
        size_t firstSlash = dirPart.find('/');
        std::string firstSeg = (firstSlash != std::string::npos)
                                   ? dirPart.substr(0, firstSlash)
                                   : dirPart;
        if (!firstSeg.empty()) {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            needAppPrefetch = (m_folders.count(BuildChildCacheKey(appFolder, firstSeg)) == 0);
        }
        if (needAppPrefetch && !create &&
            IsKnownMissingInListedFolder(appFolder, firstSeg, true)) {
            needAppPrefetch = false;
        }
    }
    if (needAppPrefetch) {
        bool freshEmpty = false;
        if (dirPart.empty()) {
            freshEmpty = IsKnownEmptyFreshFolderChild(appFolder, outLeafName, /*isFolder=*/false);
        } else {
            size_t firstSlash = dirPart.find('/');
            std::string firstSeg = (firstSlash != std::string::npos)
                                       ? dirPart.substr(0, firstSlash)
                                       : dirPart;
            freshEmpty = IsKnownEmptyFreshFolderChild(appFolder, firstSeg, /*isFolder=*/true);
        }
        if (freshEmpty) needAppPrefetch = false;
    }
    if (needAppPrefetch) {
        PrefetchAppFolder(appFolder);
    }

    if (dirPart.empty()) {
        outParentId = appFolder;
        return LookupStatus::Exists;
    }
    return ResolveSubfolders(appFolder, dirPart, &outParentId, create);
}

bool GoogleDriveProvider::DoDriveDelete(uint32_t accountId, uint32_t appId,
                                          const std::string& filename) {
    if (GetAccessToken().empty()) return false;

    std::string parentId, leafName;
    auto status = ResolvePath(accountId, appId, filename, parentId, leafName, /*create=*/false);
    if (status == LookupStatus::Missing) {
        LOG("[GDrive] %s not on Drive, nothing to delete", filename.c_str());
        return true;
    }
    if (status != LookupStatus::Exists) return false;

    std::string cachedId;
    if (TryGetUniqueCachedFileIdFromListedFolder(parentId, leafName, cachedId)) {
        if (!DeleteById(cachedId)) return false;
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            m_metaContentCache.erase(cachedId);
            auto lit = m_listedFolders.find(parentId);
            if (lit != m_listedFolders.end()) {
                lit->second.hasItems = false;
                lit->second.items.clear();
            }
            m_cacheDirty = true;
        }
        InvalidateFileChild(parentId, leafName);
        LOG("[GDrive] Deleted %s for acct %u app %u", filename.c_str(), accountId, appId);
        return true;
    }

    auto duplicateLookup = FindDuplicateFileIdsInFolder(leafName, parentId);
    if (!duplicateLookup.ok) return false;
    if (duplicateLookup.ids.empty()) {
        LOG("[GDrive] %s not on Drive, nothing to delete", filename.c_str());
        return true;
    }
    bool ok = true;
    for (const auto& fileId : duplicateLookup.ids) {
        if (!DeleteById(fileId)) ok = false;
    }
    if (ok) {
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            for (const auto& fileId : duplicateLookup.ids) {
                m_metaContentCache.erase(fileId);
            }
            auto lit = m_listedFolders.find(parentId);
            if (lit != m_listedFolders.end()) {
                lit->second.hasItems = false;
                lit->second.items.clear();
            }
            m_cacheDirty = true;
        }
        InvalidateFileChild(parentId, leafName);
        LOG("[GDrive] Deleted %s for acct %u app %u", filename.c_str(), accountId, appId);
    }
    return ok;
}

bool GoogleDriveProvider::UploadInternal(const std::string& path,
                                          const uint8_t* data, size_t len,
                                          bool skipIfExists, bool* outSkipped) {
    if (outSkipped) *outSkipped = false;
    uint32_t accountId, appId;
    std::string relFilename;
    if (!ParsePath(path, accountId, appId, relFilename) || relFilename.empty()) {
        LOG("[GDriveProvider] Upload: bad path '%s'", path.c_str());
        return false;
    }

    std::string parentId, leafName;
    if (ResolvePath(accountId, appId, relFilename, parentId, leafName, /*create=*/true) != LookupStatus::Exists)
        return false;

    auto existingId = GetCachedFileId(leafName, parentId);
    bool knownEmptyFresh = existingId.empty() &&
                           IsKnownEmptyFreshFolderChild(parentId, leafName, /*isFolder=*/false);
    if (skipIfExists) {
        if (!existingId.empty()) {
            if (outSkipped) *outSkipped = true;
            return true;
        }
        if (!knownEmptyFresh) {
            std::string foundId;
            auto findStatus = FindFileInFolderStatus(leafName, parentId, &foundId);
            if (findStatus == LookupStatus::Error) {
                LOG("[GDriveProvider] Upload FAILED (lookup error) %s", path.c_str());
                return false;
            }
            if (findStatus == LookupStatus::Exists) {
                if (outSkipped) *outSkipped = true;
                return true;
            }
        }
        // LookupStatus::Missing (or freshly created empty folder) -> create directly.
    }

    UploadStatus uploadStatus = UploadStatus::Error;
    if (!existingId.empty()) {
        // Trust cached ID; UploadOrUpdate returns MissingTarget on HTTP 404 so we
        // only spend a files.list query when the cached ID is actually stale.
        uploadStatus = UploadOrUpdate(leafName, parentId, data, len, 0, existingId);
        if (uploadStatus == UploadStatus::MissingTarget) {
            if (ResolvePath(accountId, appId, relFilename, parentId, leafName, /*create=*/true)
                != LookupStatus::Exists) {
                return false;
            }
            std::string foundId;
            auto findStatus = FindFileInFolderStatus(leafName, parentId, &foundId);
            if (findStatus == LookupStatus::Error) {
                LOG("[GDriveProvider] Upload FAILED (re-lookup error) %s", path.c_str());
                return false;
            }
            uploadStatus = UploadOrUpdate(leafName, parentId, data, len, 0, foundId);
        }
    } else {
        std::string foundId;
        if (!skipIfExists && !knownEmptyFresh) {
            auto findStatus = FindFileInFolderStatus(leafName, parentId, &foundId);
            if (findStatus == LookupStatus::Error) {
                LOG("[GDriveProvider] Upload FAILED (lookup error) %s", path.c_str());
                return false;
            }
        }
        uploadStatus = UploadOrUpdate(leafName, parentId, data, len, 0, foundId);
        // Dedup check: delete stale copies if cross-PC race created duplicates.
        // Skip for immutable CAS blobs, freshly created empty folders, and while recently rate-limited.
        bool isBlob = (relFilename.rfind("blobs/", 0) == 0);
        if (uploadStatus == UploadStatus::Success && foundId.empty() &&
            !isBlob && !knownEmptyFresh && !WasRecentlyRateLimited()) {
            std::string verifiedId;
            FindFileInFolderStatus(leafName, parentId, &verifiedId);
        }
    }

    bool ok = uploadStatus == UploadStatus::Success;
    if (ok)
        LOG("[GDriveProvider] Uploaded %s (%zu bytes)", path.c_str(), len);
    else
        LOG("[GDriveProvider] Upload FAILED %s", path.c_str());
    return ok;
}

bool GoogleDriveProvider::Upload(const std::string& path,
                                  const uint8_t* data, size_t len) {
    return UploadInternal(path, data, len, /*skipIfExists=*/false, nullptr);
}

bool GoogleDriveProvider::UploadBatch(const std::vector<UploadItem>& items) {
    // Drive has no batch upload API. Keep parallelism conservative to stay within
    // Google Drive's per-minute query-cost quota.
    if (items.empty()) return true;

    // Per-batch throughput telemetry: wall time + rate-limit hit delta.
    auto batchStart = std::chrono::steady_clock::now();
    uint64_t rlBefore = g_rateLimitHits.load(std::memory_order_relaxed);

    static constexpr size_t kMaxParallel = 2;
    // Lower than native's 64MB: Drive throttles per connection, so capping in-flight
    // bytes keeps each blob above the request receive timeout on a home uplink.
    // Runtime-configurable (config.json "upload_inflight_mb"); default 24 MB.
    const uint64_t kMaxBytesInFlight =
        g_uploadInFlightCapBytes.load(std::memory_order_relaxed);

    std::atomic<size_t> next{0};
    std::atomic<bool> failed{false};
    std::atomic<size_t> dedupSkips{0};        // CAS-existing blobs skipped in-worker
    std::mutex doneMtx;
    std::vector<std::string> uploadedPaths;   // for rollback, guarded by doneMtx

    // Worker: claim items by index until exhausted or a failure is seen.
    auto worker = [&]() {
        for (;;) {
            if (failed.load(std::memory_order_relaxed) || IsShuttingDown()) return;
            size_t i = next.fetch_add(1, std::memory_order_relaxed);
            if (i >= items.size()) return;
            const UploadItem& item = items[i];
            // An exception escaping a std::thread entry calls std::terminate, so catch
            // here (bad_alloc is likelier with multiple buffers in flight).
            bool ok = false;
            try {
                // Single lookup + CAS dedup: skip upload if blob already exists.
                bool skipped = false;
                ok = UploadInternal(item.path, item.data.data(), item.data.size(),
                                    /*skipIfExists=*/true, &skipped);
                if (ok) {
                    if (skipped) {
                        dedupSkips.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        std::lock_guard<std::mutex> lk(doneMtx);
                        uploadedPaths.push_back(item.path);
                    }
                }
            } catch (const std::exception& e) {
                LOG("[GDriveProvider] UploadBatch: worker threw on '%s': %s",
                    item.path.c_str(), e.what());
            } catch (...) {
                LOG("[GDriveProvider] UploadBatch: worker threw (unknown) on '%s'",
                    item.path.c_str());
            }
            if (!ok) {
                failed.store(true, std::memory_order_relaxed);
                LOG("[GDriveProvider] UploadBatch: failed to upload '%s'", item.path.c_str());
                return;
            }
        }
    };

    // Worker count = min(kMaxParallel, items), capped further by avg size so total
    // bytes in flight stay roughly under kMaxBytesInFlight.
    uint64_t totalBytes = 0;
    for (const auto& it : items) totalBytes += it.data.size();
    size_t byCount = (std::min)(kMaxParallel, items.size());
    size_t byBytes = byCount;
    if (totalBytes > kMaxBytesInFlight && items.size() > 1) {
        // Keep concurrent bytes roughly under the cap (avg item size based).
        uint64_t avg = totalBytes / items.size();
        if (avg > 0) {
            size_t cap = (size_t)(kMaxBytesInFlight / avg);
            byBytes = (cap < 1) ? 1 : cap;
        }
    }
    size_t workerCount = (std::min)(byCount, byBytes);
    if (WasRecentlyRateLimited()) workerCount = 1;
    if (workerCount < 1) workerCount = 1;

    std::vector<std::thread> pool;
    pool.reserve(workerCount);

    // Plain spawn-then-join worker pool. BMainLoop responsiveness is handled by the
    // CompleteBatch handler (PumpUntil at the active-coroutine level), not here -- the
    // coroutine is inactive this deep, so a yield would corrupt it.
    for (size_t t = 0; t < workerCount; ++t) pool.emplace_back(worker);
    for (auto& th : pool) th.join();

    if (failed.load(std::memory_order_relaxed)) {
        if (WasRecentlyRateLimited()) {
            LOG("[GDriveProvider] UploadBatch: a parallel upload failed; skipping rollback of %zu blob(s) due to recent rate limit",
                uploadedPaths.size());
        } else {
            LOG("[GDriveProvider] UploadBatch: a parallel upload failed; rolling back %zu uploaded blob(s)",
                uploadedPaths.size());
            for (const auto& path : uploadedPaths) Remove(path);
        }
        return false;
    }
    double elapsedSec = std::chrono::duration<double>(
        std::chrono::steady_clock::now() - batchStart).count();
    uint64_t rlHits = g_rateLimitHits.load(std::memory_order_relaxed) - rlBefore;
    double filesPerSec = elapsedSec > 0 ? items.size() / elapsedSec : 0.0;
    double mbPerSec = elapsedSec > 0 ? (totalBytes / (1024.0 * 1024.0)) / elapsedSec : 0.0;
    LOG("[GDriveProvider] UploadBatch: %zu file(s) (%zu uploaded, %zu CAS-skipped) "
        "with %zu parallel worker(s) in %.1fs (%.2f files/s, %.2f MB/s, %llu rate-limit hits)",
        items.size(), items.size() - dedupSkips.load(), dedupSkips.load(),
        workerCount, elapsedSec, filesPerSec, mbPerSec,
        (unsigned long long)rlHits);
    return true;
}

bool GoogleDriveProvider::Download(const std::string& path,
                                    std::vector<uint8_t>& outData) {
    uint32_t accountId, appId;
    std::string relFilename;
    if (!ParsePath(path, accountId, appId, relFilename) || relFilename.empty()) {
        LOG("[GDriveProvider] Download: bad path '%s'", path.c_str());
        return false;
    }

    std::string parentId, leafName;
    auto status = ResolvePath(accountId, appId, relFilename, parentId, leafName, /*create=*/false);
    if (status == LookupStatus::Missing) {
        LOG("[GDriveProvider] Download: '%s' not found on Drive", path.c_str());
        return false;
    }
    if (status != LookupStatus::Exists)
        return false;

    auto cachedId = GetCachedFileId(leafName, parentId);
    if (!cachedId.empty() && IsCacheableMetadataName(leafName) && !m_cachePath.empty()) {
        bool changesFresh = EnsureChangesSynced();
        cachedId = GetCachedFileId(leafName, parentId);
        if (changesFresh && !cachedId.empty()) {
            std::string cachedContent;
            {
                std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                auto cit = m_metaContentCache.find(cachedId);
                if (cit != m_metaContentCache.end()) {
                    cachedContent = cit->second.content;
                }
            }
            if (!cachedContent.empty()) {
                outData.assign(cachedContent.begin(), cachedContent.end());
                LOG("[GDriveProvider] Downloaded %s (%zu bytes, changes-cache hit)",
                    path.c_str(), outData.size());
                return true;
            }
        }
    }

    if (!cachedId.empty()) {
        auto dl = DownloadFileByIdStatus(cachedId, outData);
        if (dl == DownloadStatus::Ok) {
            if (IsCacheableMetadata(leafName, outData.data(), outData.size())) {
                {
                    std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
                    if (!m_changesToken.empty()) {
                        std::string md5 = ComputeMd5Hex(outData.data(), outData.size());
                        m_metaContentCache[cachedId] = {
                            std::string(reinterpret_cast<const char*>(outData.data()), outData.size()),
                            std::move(md5)
                        };
                        m_cacheDirty = true;
                    }
                }
                SaveIdCache(/*force=*/false);
            }
            LOG("[GDriveProvider] Downloaded %s (%zu bytes)", path.c_str(), outData.size());
            return true;
        }
        if (dl == DownloadStatus::Error) {
            LOG("[GDriveProvider] Download FAILED %s", path.c_str());
            return false;
        }
        // Stale cached ID (404): invalidate and fall through to lookup.
        InvalidateFileChild(parentId, leafName);
        InvalidateFolderListing(parentId);
    }

    if (cachedId.empty() && IsKnownMissingFile(parentId, leafName)) {
        LOG("[GDriveProvider] Download: '%s' not found on Drive", path.c_str());
        return false;
    }

    std::string fileId;
    auto fileStatus = FindFileInFolderStatus(leafName, parentId, &fileId);
    if (fileStatus == LookupStatus::Missing) {
        LOG("[GDriveProvider] Download: '%s' not found on Drive", path.c_str());
        return false;
    }
    if (fileStatus != LookupStatus::Exists) {
        LOG("[GDriveProvider] Download FAILED (lookup error) %s", path.c_str());
        return false;
    }

    auto dl = DownloadFileByIdStatus(fileId, outData);
    if (dl != DownloadStatus::Ok) {
        LOG("[GDriveProvider] Download FAILED %s", path.c_str());
        return false;
    }

    if (IsCacheableMetadata(leafName, outData.data(), outData.size())) {
        {
            std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
            if (!m_changesToken.empty()) {
                std::string md5 = ComputeMd5Hex(outData.data(), outData.size());
                m_metaContentCache[fileId] = {
                    std::string(reinterpret_cast<const char*>(outData.data()), outData.size()),
                    std::move(md5)
                };
                m_cacheDirty = true;
            }
        }
        SaveIdCache(/*force=*/false);
    }

    LOG("[GDriveProvider] Downloaded %s (%zu bytes)", path.c_str(), outData.size());
    return true;
}

bool GoogleDriveProvider::Remove(const std::string& path) {
    uint32_t accountId, appId;
    std::string relFilename;
    if (!ParsePath(path, accountId, appId, relFilename) || relFilename.empty()) {
        LOG("[GDriveProvider] Remove: bad path '%s'", path.c_str());
        return false;
    }

    bool ok = DoDriveDelete(accountId, appId, relFilename);
    if (ok)
        LOG("[GDriveProvider] Removed %s", path.c_str());
    return ok;
}

ICloudProvider::ExistsStatus GoogleDriveProvider::CheckExists(const std::string& path) {
    uint32_t accountId, appId;
    std::string relFilename;
    if (!ParsePath(path, accountId, appId, relFilename) || relFilename.empty())
        return ExistsStatus::Error;

    std::string parentId, leafName;
    auto status = ResolvePath(accountId, appId, relFilename, parentId, leafName, /*create=*/false);
    if (status == LookupStatus::Missing) return ExistsStatus::Missing;
    if (status != LookupStatus::Exists) return ExistsStatus::Error;

    if (GetCachedFileId(leafName, parentId).empty() &&
        IsKnownMissingFile(parentId, leafName)) {
        return ExistsStatus::Missing;
    }

    auto fileStatus = FindFileInFolderStatus(leafName, parentId);
    if (fileStatus == LookupStatus::Exists) return ExistsStatus::Exists;
    if (fileStatus == LookupStatus::Missing) return ExistsStatus::Missing;
    return ExistsStatus::Error;
}

std::vector<ICloudProvider::FileInfo>
GoogleDriveProvider::List(const std::string& prefix) {
    std::vector<FileInfo> result;
    ListChecked(prefix, result);
    return result;
}

bool GoogleDriveProvider::ListSubfoldersChecked(const std::string& prefix,
                                                std::vector<std::string>& outFolders) {
    // Used by CLI list-remote-app-ids to avoid full recursive enumeration.
    outFolders.clear();

    uint32_t accountId, appId;
    std::string relPrefix;
    if (!ParsePath(prefix, accountId, appId, relPrefix)) {
        LOG("[GDriveProvider] ListSubfolders '%s': unparseable prefix", prefix.c_str());
        return false;
    }

    // Only account-wide listing makes sense for subfolder enumeration
    if (appId != kNoAppId) {
        // For app-level prefix, fall back to default implementation
        return ICloudProvider::ListSubfoldersChecked(prefix, outFolders);
    }

    // A missing root or account folder means no data has been uploaded yet,
    // which is an empty result rather than a failure.
    std::string rootId;
    auto rootStatus = LookupRootFolder(&rootId);
    if (rootStatus == LookupStatus::Missing) return true;
    if (rootStatus != LookupStatus::Exists) return false;

    std::string accountFolder;
    auto accountStatus = LookupAccountFolder(accountId, &accountFolder);
    if (accountStatus == LookupStatus::Missing) return true;
    if (accountStatus != LookupStatus::Exists) return false;

    // List immediate children of account folder (folders only)
    bool ok = false;
    auto items = ListFolder(accountFolder, &ok);
    if (!ok) return false;

    for (auto& item : items) {
        if (item.isFolder) {
            outFolders.push_back(item.name);
        }
    }

    LOG("[GDriveProvider] ListSubfolders '%s': %zu folders", prefix.c_str(), outFolders.size());
    return true;
}

bool GoogleDriveProvider::ListChecked(const std::string& prefix, std::vector<FileInfo>& result,
                                       bool* outComplete) {
    result.clear();
    if (outComplete) *outComplete = false;

    // Absent folder = complete-empty listing.
    auto returnComplete = [&]() {
        if (outComplete) *outComplete = true;
        return true;
    };

    uint32_t accountId, appId;
    std::string relPrefix;
    if (!ParsePath(prefix, accountId, appId, relPrefix)) {
        return false;
    }

    // Account-wide enumeration: walk the account folder and emit
    // {accountId}/<appId>/<rest> for every file under every app subfolder.
    if (appId == kNoAppId) {
        std::string rootId;
        auto rootStatus = LookupRootFolder(&rootId);
        if (rootStatus == LookupStatus::Error) return false;
        if (rootStatus == LookupStatus::Missing) return returnComplete();

        std::string accountFolder;
        auto accountStatus = LookupAccountFolder(accountId, &accountFolder);
        if (accountStatus == LookupStatus::Error) return false;
        if (accountStatus == LookupStatus::Missing) return returnComplete();

        std::vector<RemoteFile> remoteFiles;
        bool recursiveComplete = true;
        if (!ListRecursive(accountFolder, "", remoteFiles, &recursiveComplete)) {
            return false;
        }

        std::string basePrefix = std::to_string(accountId) + "/";
        result.reserve(remoteFiles.size());
        for (auto& rf : remoteFiles) {
            FileInfo fi;
            fi.path = basePrefix + rf.relativePath;
            fi.size = (uint64_t)rf.size;
            fi.modifiedTime = (uint64_t)rf.modifiedTime;
            result.push_back(std::move(fi));
        }

        LOG("[GDriveProvider] List '%s': %zu files (complete=%d)",
            prefix.c_str(), result.size(), (int)recursiveComplete);
        if (outComplete) *outComplete = recursiveComplete;
        return true;
    }

    std::string appFolder;
    {
        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        auto it = m_folders.find("app_" + std::to_string(accountId) + "_" + std::to_string(appId));
        if (it != m_folders.end()) appFolder = it->second;
    }
    if (appFolder.empty()) {
        auto appStatus = LookupAppFolder(accountId, appId, &appFolder);
        if (appStatus == LookupStatus::Error) return false;
        if (appStatus == LookupStatus::Missing) return returnComplete();

        std::lock_guard<std::recursive_mutex> lock(m_folderMtx);
        m_folders["app_" + std::to_string(accountId) + "_" + std::to_string(appId)] = appFolder;
    }

    // Resolve any sub-prefix (e.g. "blobs/") via ResolveSubfolders to reuse cached folder IDs.
    std::string listRoot = appFolder;
    std::string pathPrefix;
    if (!relPrefix.empty()) {
        std::string dir = relPrefix;
        if (!dir.empty() && dir.back() == '/') dir.pop_back();
        if (!dir.empty()) {
            auto status = ResolveSubfolders(appFolder, dir, &listRoot, /*create=*/false);
            if (status == LookupStatus::Error) return false;
            if (status == LookupStatus::Missing) return returnComplete();
        }
        pathPrefix = relPrefix;
        if (!pathPrefix.empty() && pathPrefix.back() != '/') pathPrefix += '/';
    }

    // Local flag so the recursion can downgrade completeness independently.
    std::vector<RemoteFile> remoteFiles;
    bool recursiveComplete = true;
    if (!ListRecursive(listRoot, "", remoteFiles, &recursiveComplete)) {
        return false;
    }

    std::string basePrefix = std::to_string(accountId) + "/" + std::to_string(appId) + "/";
    if (!pathPrefix.empty()) basePrefix += pathPrefix;

    result.reserve(remoteFiles.size());
    for (auto& rf : remoteFiles) {
        FileInfo fi;
        fi.path = basePrefix + rf.relativePath;
        fi.size = (uint64_t)rf.size;
        fi.modifiedTime = (uint64_t)rf.modifiedTime;
        result.push_back(std::move(fi));
    }

    LOG("[GDriveProvider] List '%s': %zu files (complete=%d)",
        prefix.c_str(), result.size(), (int)recursiveComplete);
    if (outComplete) *outComplete = recursiveComplete;
    return true;
}
