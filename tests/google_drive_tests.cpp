#include "google_drive_provider.h"
#include "http_util.h"
#include "json.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

static int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            ++g_failures;                                                  \
        }                                                                  \
    } while (0)

// Stubs required by cloud_provider_base.cpp when linking without WinHTTP/libcurl.
std::unique_ptr<IHttpTransport> CreateHttpTransport(const char* /*logTag*/) {
    return nullptr;
}
std::unique_ptr<ITokenStore> CreateTokenStore() {
    return nullptr;
}

namespace {

using HttpUtil::HttpResp;

constexpr const char* kRateLimitBody =
    R"({"error":{"code":403,"message":"Quota exceeded for quota metric 'Total Query Cost' and limit 'Units per minute per user' of service 'drive.googleapis.com'","errors":[{"reason":"userRateLimitExceeded"}]}})";

constexpr const char* kStorageQuotaBody =
    R"({"error":{"code":403,"message":"The user's Drive storage quota has been exceeded.","errors":[{"reason":"storageQuotaExceeded"}]}})";

struct RecordedReq {
    std::string method;
    std::string path;
    std::string body;
};

using RequestHandler = std::function<HttpResp(const char* method, const std::string& path,
                                              const std::string& body)>;

class MockDriveTransport : public IHttpTransport {
public:
    explicit MockDriveTransport(RequestHandler handler) : m_handler(std::move(handler)) {}

    bool Init() override { return true; }
    void Shutdown() override {}
    bool IsReady() const override { return true; }

    HttpResp Request(const char* method, const char* /*host*/,
                     const std::string& path, const std::string& body,
                     const std::vector<std::string>& /*headers*/) override {
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_reqs.push_back({method, path, body});
        }
        return m_handler(method, path, body);
    }

    HttpResp RequestUrl(const char* method, const std::string& fullUrl,
                        const std::string& body,
                        const std::vector<std::string>& /*headers*/) override {
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_reqs.push_back({method, fullUrl, body});
        }
        return m_handler(method, fullUrl, body);
    }

    HttpResp AuthenticatedGetWithRedirect(const std::string& /*host*/,
                                          const std::string& path,
                                          const std::string& /*authHeader*/) override {
        return Request("GET", "", path, "", {});
    }

    std::vector<RecordedReq> Requests() const {
        std::lock_guard<std::mutex> lock(m_mtx);
        return m_reqs;
    }

    void ClearRequests() {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_reqs.clear();
    }

    int Count(const std::function<bool(const RecordedReq&)>& pred) const {
        std::lock_guard<std::mutex> lock(m_mtx);
        int n = 0;
        for (const auto& r : m_reqs) {
            if (pred(r)) ++n;
        }
        return n;
    }

private:
    RequestHandler m_handler;
    mutable std::mutex m_mtx;
    std::vector<RecordedReq> m_reqs;
};

class MockTokenStore : public ITokenStore {
public:
    std::string Read(const std::string& /*path*/) override {
        int64_t exp = (int64_t)time(nullptr) + 3600;
        return R"({"access_token":"mock-access","refresh_token":"mock-refresh","expires_at":)" +
               std::to_string(exp) + "}";
    }
    bool Write(const std::string& /*path*/, const std::string& /*json*/) override {
        return true;
    }
    bool IsEncryptionAvailable() const override { return true; }
};

class TestableGDrive : public GoogleDriveProvider {
public:
    using GoogleDriveProvider::IsRateLimited;
};

bool IsFilesListQuery(const RecordedReq& r) {
    return r.method == "GET" && r.path.rfind("/drive/v3/files?q=", 0) == 0;
}

bool IsFolderCreate(const RecordedReq& r) {
    return r.method == "POST" && r.path.rfind("/drive/v3/files?", 0) == 0;
}

bool IsFileUploadCreate(const RecordedReq& r) {
    return r.method == "POST" && r.path.rfind("/upload/drive/v3/files?", 0) == 0;
}

HttpResp JsonOk(const std::string& body) {
    HttpResp r;
    r.status = 200;
    r.body = body;
    return r;
}

HttpResp Json403RateLimit(const std::string& retryAfter = "") {
    HttpResp r;
    r.status = 403;
    r.body = kRateLimitBody;
    if (!retryAfter.empty()) r.headers["retry-after"] = retryAfter;
    return r;
}

std::string DecodedQuery(const std::string& path) {
    auto qpos = path.find("q=");
    if (qpos == std::string::npos) return {};
    auto amp = path.find('&', qpos);
    std::string encoded = (amp == std::string::npos)
                              ? path.substr(qpos + 2)
                              : path.substr(qpos + 2, amp - (qpos + 2));
    return HttpUtil::UrlDecode(encoded);
}

// Helper for a clean Drive hierarchy: CloudRedirect (root_id) -> 123 (acct_id) -> 456 (app_id).
HttpResp BaseHierarchyHandler(const std::string& path, bool* handled) {
    *handled = false;
    std::string q = DecodedQuery(path);
    if (q.find("name='CloudRedirect'") != std::string::npos) {
        *handled = true;
        return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
    }
    if (q.find("name='123'") != std::string::npos && q.find("'root_id' in parents") != std::string::npos) {
        *handled = true;
        return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
    }
    if (q.find("'acct_id' in parents and trashed=false") != std::string::npos) {
        *handled = true;
        return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
    }
    if (q.find("'app_id' in parents and trashed=false") != std::string::npos) {
        *handled = true;
        return JsonOk(R"({"files":[]})");
    }
    return {};
}

// 1. CheckExists must return Error (not Missing) when folder/file lookup gets HTTP 403.
void TestErrorNotTreatedAsMissingOnRead() {
    MockDriveTransport* raw = nullptr;
    auto handler = [](const char*, const std::string& path, const std::string&) {
        std::string q = DecodedQuery(path);
        if (q.find("'app_id' in parents and trashed=false") != std::string::npos) {
            return JsonOk(R"({"files":[{"id":"blobs_id","name":"blobs","mimeType":"application/vnd.google-apps.folder"}]})");
        }
        bool handled = false;
        auto base = BaseHierarchyHandler(path, &handled);
        if (handled) return base;
        // File lookup inside blobs folder fails with HTTP 403 rate limit.
        return Json403RateLimit();
    };
    auto tr = std::make_unique<MockDriveTransport>(handler);
    raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    auto st = p.CheckExists("123/456/blobs/save.dat");
    CHECK(st == ICloudProvider::ExistsStatus::Error);
    CHECK(raw->Count(IsFolderCreate) == 0);
}

// 2. HTTP 403 during root/account/app/subfolder lookup must never call CreateDriveFolder.
void TestErrorDoesNotCreateDuplicateFolders() {
    // Part A: 403 on root lookup
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [](const char*, const std::string&, const std::string&) {
                return Json403RateLimit();
            });
        auto* raw = tr.get();
        GoogleDriveProvider p;
        p.SetBackoffUnitMsForTest(0);
        p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

        const uint8_t payload[] = {'h', 'i'};
        CHECK(!p.Upload("123/456/blobs/sub/save.dat", payload, sizeof(payload)));
        CHECK(raw->Count(IsFolderCreate) == 0);
    }

    // Part B: root/account/app succeed, subfolder lookup returns 403
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [](const char*, const std::string& path, const std::string&) {
                bool handled = false;
                auto base = BaseHierarchyHandler(path, &handled);
                if (handled) return base;
                return Json403RateLimit();
            });
        auto* raw = tr.get();
        GoogleDriveProvider p;
        p.SetBackoffUnitMsForTest(0);
        p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

        const uint8_t payload[] = {'h', 'i'};
        CHECK(!p.Upload("123/456/blobs/sub/save.dat", payload, sizeof(payload)));
        CHECK(raw->Count(IsFolderCreate) == 0);
    }
}

// 3. HTTP 403 during file lookup in Upload must fail without POSTing a duplicate file.
void TestErrorDoesNotCreateDuplicateFilesOnUpload() {
    auto tr = std::make_unique<MockDriveTransport>(
        [](const char*, const std::string& path, const std::string&) {
            bool handled = false;
            auto base = BaseHierarchyHandler(path, &handled);
            if (handled) return base;
            return Json403RateLimit();
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    const uint8_t payload[] = {'a', 'b', 'c'};
    CHECK(!p.Upload("123/456/state.cloudredirect", payload, sizeof(payload)));
    CHECK(raw->Count(IsFileUploadCreate) == 0);
}

// 4. Download uses cached file ID (0 files.list queries on 2nd download) and re-resolves on 404.
void TestDownloadUsesCachedFileId() {
    std::atomic<bool> staleFirstId{false};
    auto tr = std::make_unique<MockDriveTransport>(
        [&](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
            if (q.find("'app_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"state_v1","name":"state.cloudredirect","mimeType":"application/octet-stream","size":"5"}]})");
            if (q.find("name='state.cloudredirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"state_v2","createdTime":"2026-01-02T00:00:00Z"}]})");
            if (std::string(method) == "GET" && path == "/drive/v3/files/state_v1?alt=media") {
                if (staleFirstId.load()) {
                    HttpResp r;
                    r.status = 404;
                    return r;
                }
                return JsonOk("hello");
            }
            if (std::string(method) == "GET" && path == "/drive/v3/files/state_v2?alt=media")
                return JsonOk("world");
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<uint8_t> data;
    CHECK(p.Download("123/456/state.cloudredirect", data));
    CHECK(std::string(data.begin(), data.end()) == "hello");

    raw->ClearRequests();
    CHECK(p.Download("123/456/state.cloudredirect", data));
    CHECK(std::string(data.begin(), data.end()) == "hello");
    CHECK(raw->Count(IsFilesListQuery) == 0);

    // Simulate stale ID returning 404 -> invalidates cache and re-resolves state_v2.
    staleFirstId.store(true);
    raw->ClearRequests();
    CHECK(p.Download("123/456/state.cloudredirect", data));
    CHECK(std::string(data.begin(), data.end()) == "world");
    CHECK(raw->Count(IsFilesListQuery) == 1);
}

// 5. Upload trusts cached file ID without pre-verify files.list; re-resolves on 404.
void TestUploadUsesCachedFileIdWithoutPreVerify() {
    std::atomic<bool> staleFirstId{false};
    auto tr = std::make_unique<MockDriveTransport>(
        [&](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
            if (q.find("'app_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"state_v1","name":"state.cloudredirect","mimeType":"application/octet-stream","size":"5"}]})");
            if (q.find("name='state.cloudredirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"state_v2","createdTime":"2026-01-02T00:00:00Z"}]})");
            if (std::string(method) == "PATCH" && path.find("/state_v1?") != std::string::npos) {
                if (staleFirstId.load()) {
                    HttpResp r;
                    r.status = 404;
                    return r;
                }
                return JsonOk(R"({"id":"state_v1"})");
            }
            if (std::string(method) == "PATCH" && path.find("/state_v2?") != std::string::npos)
                return JsonOk(R"({"id":"state_v2"})");
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    const uint8_t payload[] = {'1', '2', '3'};
    // First upload triggers account/app prefetch (which caches state_v1), then PATCHes directly.
    CHECK(p.Upload("123/456/state.cloudredirect", payload, sizeof(payload)));

    // Second upload must do 0 files.list queries.
    raw->ClearRequests();
    CHECK(p.Upload("123/456/state.cloudredirect", payload, sizeof(payload)));
    CHECK(raw->Count(IsFilesListQuery) == 0);

    // Simulate 404 on cached ID -> invalidates, re-resolves state_v2, PATCHes state_v2.
    staleFirstId.store(true);
    raw->ClearRequests();
    CHECK(p.Upload("123/456/state.cloudredirect", payload, sizeof(payload)));
    CHECK(raw->Count(IsFilesListQuery) == 1);
    CHECK(raw->Count([](const RecordedReq& r) {
              return r.method == "PATCH" && r.path.find("/state_v2?") != std::string::npos;
          }) == 1);
}

// 6. PrefetchAccountApps resolves 5 app lookups with only 1 ListFolder query on the account folder.
void TestPrefetchAccountAppsReducesQueries() {
    auto tr = std::make_unique<MockDriveTransport>(
        [](const char*, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[
                    {"id":"a1","name":"100","mimeType":"application/vnd.google-apps.folder"},
                    {"id":"a2","name":"200","mimeType":"application/vnd.google-apps.folder"},
                    {"id":"a3","name":"300","mimeType":"application/vnd.google-apps.folder"}
                ]})");
            return JsonOk(R"({"files":[]})");
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    for (const char* app : {"100", "200", "300", "400", "500"}) {
        auto st = p.CheckExists(std::string("123/") + app + "/state.cloudredirect");
        CHECK(st == ICloudProvider::ExistsStatus::Missing);
    }

    int acctListCount = raw->Count([](const RecordedReq& r) {
        return IsFilesListQuery(r) &&
               DecodedQuery(r.path).find("'acct_id' in parents") != std::string::npos;
    });
    CHECK(acctListCount == 1);
}

// 7. UploadBatch does at most 1 lookup per item (no CheckExists + Upload double lookup).
void TestUploadBatchNoDoubleLookup() {
    std::atomic<int> nextId{1};
    auto tr = std::make_unique<MockDriveTransport>(
        [&](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
            if (q.find("'app_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"blobs_id","name":"blobs","mimeType":"application/vnd.google-apps.folder"}]})");
            if (q.find("name='existing.bin'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"ex_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='new1.bin'") != std::string::npos ||
                q.find("name='new2.bin'") != std::string::npos)
                return JsonOk(R"({"files":[]})");
            if (std::string(method) == "POST" && path.rfind("/upload/drive/v3/files?", 0) == 0) {
                int id = nextId.fetch_add(1);
                return JsonOk(R"({"id":"up_)" + std::to_string(id) + R"("})");
            }
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<ICloudProvider::UploadItem> items = {
        {"123/456/blobs/existing.bin", {1, 2}},
        {"123/456/blobs/new1.bin", {3, 4}},
        {"123/456/blobs/new2.bin", {5, 6}},
    };
    CHECK(p.UploadBatch(items));

    int exLookups = raw->Count([](const RecordedReq& r) {
        return IsFilesListQuery(r) && DecodedQuery(r.path).find("name='existing.bin'") != std::string::npos;
    });
    int n1Lookups = raw->Count([](const RecordedReq& r) {
        return IsFilesListQuery(r) && DecodedQuery(r.path).find("name='new1.bin'") != std::string::npos;
    });
    int n2Lookups = raw->Count([](const RecordedReq& r) {
        return IsFilesListQuery(r) && DecodedQuery(r.path).find("name='new2.bin'") != std::string::npos;
    });
    CHECK(exLookups == 1);
    CHECK(n1Lookups == 1);
    CHECK(n2Lookups == 1);
    CHECK(raw->Count(IsFileUploadCreate) == 2); // existing.bin skipped
}

// 8. IsRateLimited handles 429 and Drive quota 403s, but NOT storageQuotaExceeded.
void TestIsRateLimitedMatchesDriveQuotas() {
    TestableGDrive p;
    CHECK(p.IsRateLimited(429, ""));
    CHECK(p.IsRateLimited(403, R"({"reason":"rateLimitExceeded"})"));
    CHECK(p.IsRateLimited(403, R"({"reason":"userRateLimitExceeded"})"));
    CHECK(p.IsRateLimited(403, kRateLimitBody));
    CHECK(!p.IsRateLimited(403, kStorageQuotaBody));
    CHECK(!p.IsRateLimited(404, "Quota exceeded"));
    CHECK(!p.IsRateLimited(500, "internal"));
}

// 9. Shared cooldown pauses sibling threads on Retry-After, and Shutdown() wakes them immediately.
void TestSharedCooldownAndShutdownWakeup() {
    std::atomic<bool> firstHit{false};
    auto tr = std::make_unique<MockDriveTransport>(
        [&](const char*, const std::string&, const std::string&) {
            firstHit.store(true);
            return Json403RateLimit("5");
        });
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    auto start = std::chrono::steady_clock::now();
    std::thread t1([&]() { (void)p.CheckExists("123/456/state.cloudredirect"); });
    while (!firstHit.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    std::thread t2([&]() { (void)p.CheckExists("123/456/cn.cloudredirect"); });

    // Give t2 time to enter the shared cooldown wait, then interrupt via Shutdown().
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    p.Shutdown();
    t1.join();
    t2.join();
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now() - start)
                         .count();
    CHECK(elapsedMs < 1500);
}

// 10. When recently rate-limited, duplicate folder lookup returns oldest ID without merging.
void TestDuplicateCleanupDeferredUnderRateLimit() {
    std::atomic<bool> return403Once{true};
    auto tr = std::make_unique<MockDriveTransport>(
        [&](const char*, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos) {
                if (return403Once.exchange(false)) {
                    return Json403RateLimit();
                }
                return JsonOk(R"({"files":[
                    {"id":"root_old","createdTime":"2026-01-01T00:00:00Z"},
                    {"id":"root_dup","createdTime":"2026-01-02T00:00:00Z"}
                ]})");
            }
            if (q.find("'root_old' in parents") != std::string::npos)
                return JsonOk(R"({"files":[]})");
            return JsonOk(R"({"files":[]})");
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<std::string> folders;
    CHECK(p.ListSubfoldersChecked("123/", folders));

    int dupListCount = raw->Count([](const RecordedReq& r) {
        return IsFilesListQuery(r) &&
               DecodedQuery(r.path).find("'root_dup' in parents") != std::string::npos;
    });
    int patchCount = raw->Count([](const RecordedReq& r) { return r.method == "PATCH"; });
    CHECK(dupListCount == 0);
    CHECK(patchCount == 0);
}

// 11. ListChecked reuses cached subfolder IDs populated by PrefetchAppFolder (0 name='blobs' queries).
void TestListCheckedUsesCachedSubfolder() {
    auto tr = std::make_unique<MockDriveTransport>(
        [](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
            if (q.find("'app_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[
                    {"id":"blobs_id","name":"blobs","mimeType":"application/vnd.google-apps.folder"},
                    {"id":"state_id","name":"state.cloudredirect","mimeType":"application/octet-stream","size":"5"}
                ]})");
            if (q.find("'blobs_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"b1","name":"save.dat","mimeType":"application/octet-stream","size":"4"}]})");
            if (std::string(method) == "GET" && path == "/drive/v3/files/state_id?alt=media")
                return JsonOk("hello");
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<uint8_t> data;
    CHECK(p.Download("123/456/state.cloudredirect", data));

    raw->ClearRequests();
    std::vector<ICloudProvider::FileInfo> files;
    bool complete = false;
    CHECK(p.ListChecked("123/456/blobs/", files, &complete));
    CHECK(complete);
    CHECK(files.size() == 1);

    int blobsFolderLookups = raw->Count([](const RecordedReq& r) {
        return IsFilesListQuery(r) &&
               DecodedQuery(r.path).find("name='blobs'") != std::string::npos;
    });
    CHECK(blobsFolderLookups == 0);
}

// 12. PrefetchAccountApps batch-prefetches state.cloudredirect IDs in one global query
//     so downloading state.cloudredirect for each app skips per-app ListFolder calls.
void TestPrefetchAccountAppsCachesStateFilesInOneQuery() {
    auto tr = std::make_unique<MockDriveTransport>(
        [](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[
                    {"id":"app_100","name":"100","mimeType":"application/vnd.google-apps.folder"},
                    {"id":"app_200","name":"200","mimeType":"application/vnd.google-apps.folder"},
                    {"id":"app_300","name":"300","mimeType":"application/vnd.google-apps.folder"}
                ]})");
            if (q.find("name='state.cloudredirect' and mimeType!='application/vnd.google-apps.folder'") != std::string::npos)
                return JsonOk(R"({"files":[
                    {"id":"st_100","parents":["app_100"]},
                    {"id":"st_200","parents":["app_200"]},
                    {"id":"st_300","parents":["app_300"]}
                ]})");
            if (std::string(method) == "GET" && path == "/drive/v3/files/st_100?alt=media")
                return JsonOk("s100");
            if (std::string(method) == "GET" && path == "/drive/v3/files/st_200?alt=media")
                return JsonOk("s200");
            if (std::string(method) == "GET" && path == "/drive/v3/files/st_300?alt=media")
                return JsonOk("s300");
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<uint8_t> data;
    CHECK(p.Download("123/100/state.cloudredirect", data));
    CHECK(std::string(data.begin(), data.end()) == "s100");
    CHECK(p.Download("123/200/state.cloudredirect", data));
    CHECK(std::string(data.begin(), data.end()) == "s200");
    CHECK(p.Download("123/300/state.cloudredirect", data));
    CHECK(std::string(data.begin(), data.end()) == "s300");

    int perAppListCount = raw->Count([](const RecordedReq& r) {
        if (!IsFilesListQuery(r)) return false;
        std::string q = DecodedQuery(r.path);
        return q.find("'app_100' in parents") != std::string::npos ||
               q.find("'app_200' in parents") != std::string::npos ||
               q.find("'app_300' in parents") != std::string::npos;
    });
    CHECK(perAppListCount == 0);
}

// 13. Listed app folder negative-caches absent metadata files and subfolders so
//     Download/CheckExists skip redundant Drive queries until an upload clears it.
void TestListedAppFolderNegativeCacheAvoidsRedundantQueries() {
    std::atomic<bool> stateUploaded{false};
    auto tr = std::make_unique<MockDriveTransport>(
        [&](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
            if (q.find("'app_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"blobs_id","name":"blobs","mimeType":"application/vnd.google-apps.folder"}]})");
            if (q.find("name='state.cloudredirect'") != std::string::npos &&
                q.find("'app_id' in parents") != std::string::npos) {
                if (stateUploaded.load())
                    return JsonOk(R"({"files":[{"id":"st_new","createdTime":"2026-01-01T00:00:00Z"}]})");
                return JsonOk(R"({"files":[]})");
            }
            if (std::string(method) == "POST" && path.rfind("/upload/drive/v3/files?", 0) == 0) {
                stateUploaded.store(true);
                return JsonOk(R"({"id":"st_new"})");
            }
            if (std::string(method) == "GET" && path == "/drive/v3/files/st_new?alt=media")
                return JsonOk("created");
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<uint8_t> data;
    for (const char* name : {"state.cloudredirect", "manifest.cloudredirect",
                             "manifest.dat", "cn.cloudredirect"}) {
        std::string fullPath = std::string("123/456/") + name;
        CHECK(!p.Download(fullPath, data));
        CHECK(p.CheckExists(fullPath) == ICloudProvider::ExistsStatus::Missing);
    }
    CHECK(p.CheckExists("123/456/nonexistent/file.dat") == ICloudProvider::ExistsStatus::Missing);

    int appListCount = raw->Count([](const RecordedReq& r) {
        return IsFilesListQuery(r) &&
               DecodedQuery(r.path).find("'app_id' in parents and trashed=false") != std::string::npos;
    });
    int perFileLookups = raw->Count([](const RecordedReq& r) {
        if (!IsFilesListQuery(r)) return false;
        std::string q = DecodedQuery(r.path);
        return q.find("name='state.cloudredirect'") != std::string::npos ||
               q.find("name='manifest.cloudredirect'") != std::string::npos ||
               q.find("name='manifest.dat'") != std::string::npos ||
               q.find("name='cn.cloudredirect'") != std::string::npos ||
               q.find("name='nonexistent'") != std::string::npos;
    });
    CHECK(appListCount == 1);
    CHECK(perFileLookups == 0);

    // Uploading state.cloudredirect must clear its negative cache entry.
    const uint8_t payload[] = {'c', 'r', 'e', 'a', 't', 'e', 'd'};
    CHECK(p.Upload("123/456/state.cloudredirect", payload, sizeof(payload)));
    CHECK(p.Download("123/456/state.cloudredirect", data));
    CHECK(std::string(data.begin(), data.end()) == "created");
}

// 14. PrefetchAccountStateFiles negative-caches apps missing state.cloudredirect
//     so Download/CheckExists do 0 per-app files.list queries.
void TestPrefetchStateFilesNegativeCachesMissingApps() {
    auto tr = std::make_unique<MockDriveTransport>(
        [](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[
                    {"id":"app_100","name":"100","mimeType":"application/vnd.google-apps.folder"},
                    {"id":"app_200","name":"200","mimeType":"application/vnd.google-apps.folder"},
                    {"id":"app_300","name":"300","mimeType":"application/vnd.google-apps.folder"}
                ]})");
            if (q.find("name='state.cloudredirect' and mimeType!='application/vnd.google-apps.folder'") != std::string::npos)
                return JsonOk(R"({"files":[
                    {"id":"st_100","parents":["app_100"]},
                    {"id":"st_200","parents":["app_200"]}
                ]})");
            if (std::string(method) == "GET" && path == "/drive/v3/files/st_100?alt=media")
                return JsonOk("s100");
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<uint8_t> data;
    CHECK(p.Download("123/100/state.cloudredirect", data));
    CHECK(std::string(data.begin(), data.end()) == "s100");
    CHECK(!p.Download("123/300/state.cloudredirect", data));
    CHECK(p.CheckExists("123/300/state.cloudredirect") == ICloudProvider::ExistsStatus::Missing);

    int app300ListCount = raw->Count([](const RecordedReq& r) {
        return IsFilesListQuery(r) &&
               DecodedQuery(r.path).find("'app_300' in parents") != std::string::npos;
    });
    CHECK(app300ListCount == 0);
}

// 15. Persistent ID + metadata cache with Changes API avoids all files.list and
//     download calls on warm restart, and Shutdown() never resurrects a deleted cache dir.
void TestPersistentCacheAndChangesApiAvoidStartupQueries() {
    auto cacheDir = std::filesystem::temp_directory_path() / "cr_test_gdrive_cache_15";
    std::error_code ec;
    std::filesystem::remove_all(cacheDir, ec);
    std::filesystem::create_directories(cacheDir, ec);
    std::string cacheDirStr = cacheDir.string();

    // Instance 1: cold start populates persistent cache + startPageToken.
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" && path == "/drive/v3/changes/startPageToken")
                    return JsonOk(R"({"startPageToken":"tok_1"})");
                std::string q = DecodedQuery(path);
                if (q.find("name='CloudRedirect'") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
                if (q.find("name='123'") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
                if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                    return JsonOk(R"({"files":[
                        {"id":"app_100","name":"100","mimeType":"application/vnd.google-apps.folder"},
                        {"id":"app_200","name":"200","mimeType":"application/vnd.google-apps.folder"}
                    ]})");
                if (q.find("name='state.cloudredirect' and mimeType!='application/vnd.google-apps.folder'") != std::string::npos)
                    return JsonOk(R"({"files":[
                        {"id":"st_100","parents":["app_100"]},
                        {"id":"st_200","parents":["app_200"]}
                    ]})");
                if (std::string(method) == "GET" && path == "/drive/v3/files/st_100?alt=media")
                    return JsonOk("v1_100");
                if (std::string(method) == "GET" && path == "/drive/v3/files/st_200?alt=media")
                    return JsonOk("v1_200");
                HttpResp r;
                r.status = 404;
                return r;
            });
        GoogleDriveProvider p1;
        p1.SetBackoffUnitMsForTest(0);
        p1.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p1.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> data;
        CHECK(p1.Download("123/100/state.cloudredirect", data));
        CHECK(std::string(data.begin(), data.end()) == "v1_100");
        CHECK(p1.Download("123/200/state.cloudredirect", data));
        CHECK(std::string(data.begin(), data.end()) == "v1_200");
        p1.Shutdown();
    }

    CHECK(std::filesystem::exists(cacheDir / "gdrive_id_cache.json", ec));

    // Instance 2: warm restart with zero Drive changes.
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" &&
                    path.rfind("/drive/v3/changes?pageToken=tok_1", 0) == 0) {
                    return JsonOk(R"({"changes":[],"newStartPageToken":"tok_1"})");
                }
                // Any files.list or ?alt=media call would be a regression.
                HttpResp r;
                r.status = 500;
                return r;
            });
        auto* raw = tr.get();
        GoogleDriveProvider p2;
        p2.SetBackoffUnitMsForTest(0);
        p2.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p2.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> data;
        CHECK(p2.Download("123/100/state.cloudredirect", data));
        CHECK(std::string(data.begin(), data.end()) == "v1_100");
        CHECK(p2.Download("123/200/state.cloudredirect", data));
        CHECK(std::string(data.begin(), data.end()) == "v1_200");
        CHECK(p2.CheckExists("123/999/state.cloudredirect") == ICloudProvider::ExistsStatus::Missing);

        int filesListCount = raw->Count(IsFilesListQuery);
        int mediaDownloadCount = raw->Count([](const RecordedReq& r) {
            return r.method == "GET" && r.path.find("alt=media") != std::string::npos;
        });
        int changesCount = raw->Count([](const RecordedReq& r) {
            return r.method == "GET" && r.path.rfind("/drive/v3/changes?", 0) == 0;
        });
        CHECK(filesListCount == 0);
        CHECK(mediaDownloadCount == 0);
        CHECK(changesCount == 1);

        // Simulate UI "Reset Local CloudRedirect Cache" deleting storage dir while running.
        std::filesystem::remove_all(cacheDir, ec);
        p2.Shutdown();
        CHECK(!std::filesystem::exists(cacheDir, ec));
        CHECK(!std::filesystem::exists(cacheDir / "gdrive_id_cache.json", ec));
    }

    std::filesystem::remove_all(cacheDir, ec);
}

// 16. Changes API evicts modified state.cloudredirect cache entries and discovers
//     new app folders/files without issuing files.list queries.
void TestChangesApiEvictsModifiedStateAndDiscoversNewApp() {
    auto cacheDir = std::filesystem::temp_directory_path() / "cr_test_gdrive_cache_16";
    std::error_code ec;
    std::filesystem::remove_all(cacheDir, ec);
    std::filesystem::create_directories(cacheDir, ec);
    std::string cacheDirStr = cacheDir.string();

    // Seed cache with Instance 1.
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" && path == "/drive/v3/changes/startPageToken")
                    return JsonOk(R"({"startPageToken":"tok_1"})");
                std::string q = DecodedQuery(path);
                if (q.find("name='CloudRedirect'") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
                if (q.find("name='123'") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
                if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                    return JsonOk(R"({"files":[
                        {"id":"app_100","name":"100","mimeType":"application/vnd.google-apps.folder"},
                        {"id":"app_200","name":"200","mimeType":"application/vnd.google-apps.folder"}
                    ]})");
                if (q.find("name='state.cloudredirect' and mimeType!='application/vnd.google-apps.folder'") != std::string::npos)
                    return JsonOk(R"({"files":[
                        {"id":"st_100","parents":["app_100"]},
                        {"id":"st_200","parents":["app_200"]}
                    ]})");
                if (std::string(method) == "GET" && path == "/drive/v3/files/st_100?alt=media")
                    return JsonOk("v1_100");
                if (std::string(method) == "GET" && path == "/drive/v3/files/st_200?alt=media")
                    return JsonOk("v1_200");
                HttpResp r;
                r.status = 404;
                return r;
            });
        GoogleDriveProvider p1;
        p1.SetBackoffUnitMsForTest(0);
        p1.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p1.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> data;
        CHECK(p1.Download("123/100/state.cloudredirect", data));
        CHECK(p1.Download("123/200/state.cloudredirect", data));
        p1.Shutdown();
    }

    // Instance 2: cross-PC update modifies st_100 and adds app 300 + st_300.
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" &&
                    path.rfind("/drive/v3/changes?pageToken=tok_1", 0) == 0) {
                    return JsonOk(R"({
                        "newStartPageToken":"tok_2",
                        "changes":[
                            {"fileId":"st_100","removed":false,"file":{"id":"st_100","name":"state.cloudredirect","mimeType":"application/json","parents":["app_100"],"trashed":false}},
                            {"fileId":"app_300","removed":false,"file":{"id":"app_300","name":"300","mimeType":"application/vnd.google-apps.folder","parents":["acct_id"],"trashed":false}},
                            {"fileId":"st_300","removed":false,"file":{"id":"st_300","name":"state.cloudredirect","mimeType":"application/json","parents":["app_300"],"trashed":false}}
                        ]
                    })");
                }
                if (std::string(method) == "GET" && path == "/drive/v3/files/st_100?alt=media")
                    return JsonOk("v2_100");
                if (std::string(method) == "GET" && path == "/drive/v3/files/st_300?alt=media")
                    return JsonOk("v1_300");
                HttpResp r;
                r.status = 500;
                return r;
            });
        auto* raw = tr.get();
        GoogleDriveProvider p2;
        p2.SetBackoffUnitMsForTest(0);
        p2.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p2.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> data;
        CHECK(p2.Download("123/100/state.cloudredirect", data));
        CHECK(std::string(data.begin(), data.end()) == "v2_100");
        CHECK(p2.Download("123/200/state.cloudredirect", data));
        CHECK(std::string(data.begin(), data.end()) == "v1_200");
        CHECK(p2.Download("123/300/state.cloudredirect", data));
        CHECK(std::string(data.begin(), data.end()) == "v1_300");

        int filesListCount = raw->Count(IsFilesListQuery);
        int st200Downloads = raw->Count([](const RecordedReq& r) {
            return r.method == "GET" && r.path == "/drive/v3/files/st_200?alt=media";
        });
        CHECK(filesListCount == 0);
        CHECK(st200Downloads == 0);
        p2.Shutdown();
    }

    std::filesystem::remove_all(cacheDir, ec);
}

// 17. FindFileInFolderStatus omits orderBy= and selects newest modifiedTime locally.
void TestFindFileSortsByModifiedTimeLocallyWithoutOrderBy() {
    auto tr = std::make_unique<MockDriveTransport>(
        [](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
            if (q.find("'app_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[
                    {"id":"dup_1","name":"state.cloudredirect","mimeType":"application/json"},
                    {"id":"dup_2","name":"state.cloudredirect","mimeType":"application/json"}
                ]})");
            if (q.find("name='state.cloudredirect'") != std::string::npos &&
                q.find("'app_id' in parents") != std::string::npos) {
                return JsonOk(R"({"files":[
                    {"id":"older_id","modifiedTime":"2026-01-01T00:00:00Z"},
                    {"id":"newer_id","modifiedTime":"2026-01-02T00:00:00Z"}
                ]})");
            }
            if (std::string(method) == "DELETE")
                return JsonOk("{}");
            if (std::string(method) == "GET" && path == "/drive/v3/files/newer_id?alt=media")
                return JsonOk("newer-data");
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<uint8_t> data;
    CHECK(p.Download("123/456/state.cloudredirect", data));
    CHECK(std::string(data.begin(), data.end()) == "newer-data");

    int orderByCount = raw->Count([](const RecordedReq& r) {
        return r.path.find("orderBy=") != std::string::npos;
    });
    CHECK(orderByCount == 0);
}

// 18. Persistent metadata cache + Changes API also caches and evicts stats.json.
void TestChangesApiCachesAndEvictsStatsJson() {
    auto cacheDir = std::filesystem::temp_directory_path() / "cr_test_gdrive_cache_18";
    std::error_code ec;
    std::filesystem::remove_all(cacheDir, ec);
    std::filesystem::create_directories(cacheDir, ec);
    std::string cacheDirStr = cacheDir.string();

    // Instance 1: cold start downloads stats.json and persists cache + startPageToken.
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" && path == "/drive/v3/changes/startPageToken")
                    return JsonOk(R"({"startPageToken":"tok_1"})");
                std::string q = DecodedQuery(path);
                if (q.find("name='CloudRedirect'") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
                if (q.find("name='123'") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
                if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"app_0","name":"0","mimeType":"application/vnd.google-apps.folder"}]})");
                if (q.find("'app_0' in parents and trashed=false") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"stats_id","name":"stats.json","mimeType":"application/json","size":"8"}]})");
                if (std::string(method) == "GET" && path == "/drive/v3/files/stats_id?alt=media")
                    return JsonOk("stats_v1");
                HttpResp r;
                r.status = 404;
                return r;
            });
        GoogleDriveProvider p1;
        p1.SetBackoffUnitMsForTest(0);
        p1.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p1.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> data;
        CHECK(p1.Download("123/0/stats.json", data));
        CHECK(std::string(data.begin(), data.end()) == "stats_v1");
        p1.Shutdown();
    }

    // Instance 2: warm restart with no changes serves stats.json from cache.
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" &&
                    path.rfind("/drive/v3/changes?pageToken=tok_1", 0) == 0) {
                    return JsonOk(R"({"changes":[],"newStartPageToken":"tok_1"})");
                }
                HttpResp r;
                r.status = 500;
                return r;
            });
        auto* raw = tr.get();
        GoogleDriveProvider p2;
        p2.SetBackoffUnitMsForTest(0);
        p2.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p2.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> data;
        CHECK(p2.Download("123/0/stats.json", data));
        CHECK(std::string(data.begin(), data.end()) == "stats_v1");
        CHECK(raw->Count(IsFilesListQuery) == 0);
        CHECK(raw->Count([](const RecordedReq& r) {
            return r.method == "GET" && r.path.find("alt=media") != std::string::npos;
        }) == 0);
        p2.Shutdown();
    }

    // Instance 3: Changes API reports stats_id modified -> re-downloads stats_v2.
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" &&
                    path.rfind("/drive/v3/changes?pageToken=tok_1", 0) == 0) {
                    return JsonOk(R"({
                        "newStartPageToken":"tok_2",
                        "changes":[
                            {"fileId":"stats_id","removed":false,"file":{"id":"stats_id","name":"stats.json","mimeType":"application/json","parents":["app_0"],"trashed":false}}
                        ]
                    })");
                }
                if (std::string(method) == "GET" && path == "/drive/v3/files/stats_id?alt=media")
                    return JsonOk("stats_v2");
                HttpResp r;
                r.status = 500;
                return r;
            });
        auto* raw = tr.get();
        GoogleDriveProvider p3;
        p3.SetBackoffUnitMsForTest(0);
        p3.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p3.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> data;
        CHECK(p3.Download("123/0/stats.json", data));
        CHECK(std::string(data.begin(), data.end()) == "stats_v2");
        CHECK(raw->Count(IsFilesListQuery) == 0);
        p3.Shutdown();
    }

    std::filesystem::remove_all(cacheDir, ec);
}

// 19. Freshly created folders skip child lookup queries for nested uploads.
void TestFreshlyCreatedFolderSkipsChildLookups() {
    std::atomic<int> nextFolder{1};
    auto tr = std::make_unique<MockDriveTransport>(
        [&](const char* method, const std::string& path, const std::string& body) {
            std::string q = DecodedQuery(path);
            if (std::string(method) == "GET" && q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (std::string(method) == "GET" && q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (std::string(method) == "GET" && q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
            if (std::string(method) == "GET" && q.find("'app_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[]})");
            if (std::string(method) == "POST" && path == "/drive/v3/files?fields=id") {
                int idx = nextFolder.fetch_add(1);
                return JsonOk("{\"id\":\"fresh_" + std::to_string(idx) + "\"}");
            }
            if (std::string(method) == "POST" && path.find("/upload/drive/v3/files") == 0) {
                return JsonOk(R"({"id":"blob_1","md5Checksum":"abc"})");
            }
            // Any child query inside a freshly created folder should never happen!
            if (std::string(method) == "GET" && q.find("'fresh_") != std::string::npos) {
                HttpResp r;
                r.status = 500;
                return r;
            }
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::string payload = "save-bytes";
    CHECK(p.Upload("123/456/blobs/dirA/dirB/save.bin/deadbeef",
                   reinterpret_cast<const uint8_t*>(payload.data()), payload.size()));

    // Zero files.list GET queries targeting any freshly created folder ID.
    int freshChildQueries = raw->Count([](const RecordedReq& r) {
        if (r.method != "GET") return false;
        std::string q = DecodedQuery(r.path);
        return q.find("'fresh_") != std::string::npos;
    });
    CHECK(freshChildQueries == 0);
}

// 20. Remove() deletes directly by cached fileId after ListChecked() without name= lookup.
void TestDeleteUsesListedFolderCache() {
    auto tr = std::make_unique<MockDriveTransport>(
        [](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (std::string(method) == "GET" && q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (std::string(method) == "GET" && q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (std::string(method) == "GET" && q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
            if (std::string(method) == "GET" && q.find("name='blobs'") != std::string::npos &&
                q.find("'app_id' in parents") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"blobs_id","name":"blobs","mimeType":"application/vnd.google-apps.folder"}]})");
            if (std::string(method) == "GET" && q.find("'blobs_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"save_dir","name":"save.bin","mimeType":"application/vnd.google-apps.folder"}]})");
            if (std::string(method) == "GET" && q.find("'save_dir' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"blob_file_42","name":"sha123","mimeType":"application/octet-stream","size":"10"}]})");
            if (std::string(method) == "DELETE" && path == "/drive/v3/files/blob_file_42")
                return JsonOk("{}");
            HttpResp r;
            r.status = 404;
            return r;
        });
    auto* raw = tr.get();
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<ICloudProvider::FileInfo> files;
    bool complete = false;
    CHECK(p.ListChecked("123/456/blobs/", files, &complete));
    CHECK(complete);
    CHECK(files.size() == 1);

    raw->ClearRequests();
    CHECK(p.Remove("123/456/blobs/save.bin/sha123"));

    int nameLookups = raw->Count([](const RecordedReq& r) {
        if (r.method != "GET") return false;
        return DecodedQuery(r.path).find("name='sha123'") != std::string::npos;
    });
    int deletes = raw->Count([](const RecordedReq& r) {
        return r.method == "DELETE" && r.path == "/drive/v3/files/blob_file_42";
    });
    CHECK(nameLookups == 0);
    CHECK(deletes == 1);
}

// 21. Changes API keeps cached metadata when md5Checksum matches self-upload, evicts on mismatch.
void TestChangesApiKeepsCacheOnSelfUploadMd5Match() {
    auto cacheDir = std::filesystem::temp_directory_path() / "cr_test_gdrive_cache_21";
    std::error_code ec;
    std::filesystem::remove_all(cacheDir, ec);
    std::filesystem::create_directories(cacheDir, ec);
    std::string cacheDirStr = cacheDir.string();

    // Known RFC 1321 MD5 of "state_v1" is d9b182d28b4b5c3c0a775b84738f2512
    constexpr const char* kStateV1Md5 = "d9b182d28b4b5c3c0a775b84738f2512";
    constexpr const char* kOtherMd5   = "00000000000000000000000000000000";

    // Instance 1: download state.cloudredirect to seed folder/file IDs + startPageToken,
    // then upload "state_v1" returning matching md5Checksum (stored with cache entry).
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [&](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" && path == "/drive/v3/changes/startPageToken")
                    return JsonOk(R"({"startPageToken":"tok_1"})");
                std::string q = DecodedQuery(path);
                if (q.find("name='CloudRedirect'") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
                if (q.find("name='123'") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
                if (q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"app_456","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
                if (q.find("'app_456' in parents and trashed=false") != std::string::npos)
                    return JsonOk(R"({"files":[{"id":"st_id","name":"state.cloudredirect","mimeType":"application/json","size":"8"}]})");
                if (std::string(method) == "GET" && path == "/drive/v3/files/st_id?alt=media")
                    return JsonOk("state_v0");
                if (std::string(method) == "PATCH" && path.find("/upload/drive/v3/files/st_id") == 0) {
                    return JsonOk(std::string(R"({"id":"st_id","md5Checksum":")") + kStateV1Md5 + R"("})");
                }
                HttpResp r;
                r.status = 404;
                return r;
            });
        GoogleDriveProvider p1;
        p1.SetBackoffUnitMsForTest(0);
        p1.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p1.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> initData;
        CHECK(p1.Download("123/456/state.cloudredirect", initData));
        std::string v1 = "state_v1";
        CHECK(p1.Upload("123/456/state.cloudredirect",
                        reinterpret_cast<const uint8_t*>(v1.data()), v1.size()));
        p1.Shutdown();
    }

    // Instance 2: Changes API echoes st_id with the SAME md5Checksum -> cache hit, 0 alt=media GETs.
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [&](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" &&
                    path.rfind("/drive/v3/changes?pageToken=tok_1", 0) == 0) {
                    return JsonOk(std::string(R"({"newStartPageToken":"tok_2","changes":[{"fileId":"st_id","removed":false,"file":{"id":"st_id","name":"state.cloudredirect","mimeType":"application/json","parents":["app_456"],"trashed":false,"md5Checksum":")") + kStateV1Md5 + R"("}}]})");
                }
                HttpResp r;
                r.status = 500;
                return r;
            });
        auto* raw = tr.get();
        GoogleDriveProvider p2;
        p2.SetBackoffUnitMsForTest(0);
        p2.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p2.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> data;
        CHECK(p2.Download("123/456/state.cloudredirect", data));
        CHECK(std::string(data.begin(), data.end()) == "state_v1");
        CHECK(raw->Count([](const RecordedReq& r) {
            return r.method == "GET" && r.path.find("alt=media") != std::string::npos;
        }) == 0);
        p2.Shutdown();
    }

    // Instance 3: Changes API reports DIFFERENT md5Checksum -> evicts cache and downloads state_v2.
    {
        auto tr = std::make_unique<MockDriveTransport>(
            [&](const char* method, const std::string& path, const std::string&) {
                if (std::string(method) == "GET" &&
                    path.rfind("/drive/v3/changes?pageToken=tok_2", 0) == 0) {
                    return JsonOk(std::string(R"({"newStartPageToken":"tok_3","changes":[{"fileId":"st_id","removed":false,"file":{"id":"st_id","name":"state.cloudredirect","mimeType":"application/json","parents":["app_456"],"trashed":false,"md5Checksum":")") + kOtherMd5 + R"("}}]})");
                }
                if (std::string(method) == "GET" && path == "/drive/v3/files/st_id?alt=media")
                    return JsonOk("state_v2");
                HttpResp r;
                r.status = 500;
                return r;
            });
        auto* raw = tr.get();
        GoogleDriveProvider p3;
        p3.SetBackoffUnitMsForTest(0);
        p3.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());
        p3.SetLocalCacheDir(cacheDirStr);

        std::vector<uint8_t> data;
        CHECK(p3.Download("123/456/state.cloudredirect", data));
        CHECK(std::string(data.begin(), data.end()) == "state_v2");
        CHECK(raw->Count([](const RecordedReq& r) {
            return r.method == "GET" && r.path.find("alt=media") != std::string::npos;
        }) == 1);
        p3.Shutdown();
    }

    std::filesystem::remove_all(cacheDir, ec);
}

// 22. Resumable upload (> 5 MB) retries init up to 5 attempts under rate limit.
void TestResumableUploadRetriesFiveTimes() {
    std::atomic<int> initCalls{0};
    auto tr = std::make_unique<MockDriveTransport>(
        [&](const char* method, const std::string& path, const std::string&) {
            std::string q = DecodedQuery(path);
            if (std::string(method) == "GET" && q.find("name='CloudRedirect'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"root_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (std::string(method) == "GET" && q.find("name='123'") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"acct_id","createdTime":"2026-01-01T00:00:00Z"}]})");
            if (std::string(method) == "GET" && q.find("'acct_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"app_id","name":"456","mimeType":"application/vnd.google-apps.folder"}]})");
            if (std::string(method) == "GET" && q.find("'app_id' in parents and trashed=false") != std::string::npos)
                return JsonOk(R"({"files":[{"id":"big_id","name":"big.bin","mimeType":"application/octet-stream"}]})");
            if (std::string(method) == "PATCH" && path.find("uploadType=resumable") != std::string::npos) {
                int n = initCalls.fetch_add(1) + 1;
                if (n < 5) {
                    HttpResp r;
                    r.status = 403;
                    r.body = kRateLimitBody;
                    return r;
                }
                HttpResp r;
                r.status = 200;
                r.location = "https://www.googleapis.com/upload/session/abc";
                return r;
            }
            if (std::string(method) == "PUT" && path == "https://www.googleapis.com/upload/session/abc") {
                return JsonOk(R"({"id":"big_id","md5Checksum":"abc"})");
            }
            HttpResp r;
            r.status = 404;
            return r;
        });
    GoogleDriveProvider p;
    p.SetBackoffUnitMsForTest(0);
    p.InitForTest(std::move(tr), std::make_unique<MockTokenStore>());

    std::vector<uint8_t> bigData(5 * 1024 * 1024 + 16, 0x42);
    CHECK(p.Upload("123/456/big.bin", bigData.data(), bigData.size()));
    CHECK(initCalls.load() == 5);
}

} // namespace

int main() {
    TestErrorNotTreatedAsMissingOnRead();
    TestErrorDoesNotCreateDuplicateFolders();
    TestErrorDoesNotCreateDuplicateFilesOnUpload();
    TestDownloadUsesCachedFileId();
    TestUploadUsesCachedFileIdWithoutPreVerify();
    TestPrefetchAccountAppsReducesQueries();
    TestUploadBatchNoDoubleLookup();
    TestIsRateLimitedMatchesDriveQuotas();
    TestSharedCooldownAndShutdownWakeup();
    TestDuplicateCleanupDeferredUnderRateLimit();
    TestListCheckedUsesCachedSubfolder();
    TestPrefetchAccountAppsCachesStateFilesInOneQuery();
    TestListedAppFolderNegativeCacheAvoidsRedundantQueries();
    TestPrefetchStateFilesNegativeCachesMissingApps();
    TestPersistentCacheAndChangesApiAvoidStartupQueries();
    TestChangesApiEvictsModifiedStateAndDiscoversNewApp();
    TestFindFileSortsByModifiedTimeLocallyWithoutOrderBy();
    TestChangesApiCachesAndEvictsStatsJson();
    TestFreshlyCreatedFolderSkipsChildLookups();
    TestDeleteUsesListedFolderCache();
    TestChangesApiKeepsCacheOnSelfUploadMd5Match();
    TestResumableUploadRetriesFiveTimes();

    if (g_failures == 0) {
        std::printf("ALL google_drive_tests PASSED\n");
        return 0;
    }
    std::printf("%d FAILURE(S)\n", g_failures);
    return 1;
}
