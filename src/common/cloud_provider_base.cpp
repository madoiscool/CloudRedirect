// Shared OAuth2 provider logic.

#include "cloud_provider_base.h"
#include "json.h"
#include "log.h"

#include <algorithm>
#include <charconv>
#include <ctime>
#include <thread>
#include <chrono>
#include <atomic>
#include <random>

using HttpUtil::HttpResp;

namespace {
uint64_t SteadyNowMs() {
    using namespace std::chrono;
    return (uint64_t)duration_cast<milliseconds>(
        steady_clock::now().time_since_epoch()).count();
}

std::string SanitizeBodySnippet(const std::string& body, size_t maxLen = 200) {
    std::string out;
    out.reserve((std::min)(body.size(), maxLen));
    bool prevSpace = false;
    for (char c : body) {
        if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
            if (!out.empty() && !prevSpace) {
                out.push_back(' ');
                prevSpace = true;
            }
        } else {
            out.push_back(c);
            prevSpace = false;
        }
        if (out.size() >= maxLen) break;
    }
    return out;
}
} // namespace

// HTTP 429/403 hit counter for batch throughput telemetry.
std::atomic<uint64_t> g_rateLimitHits{0};

// In-flight upload byte cap (see header). Default 24 MB; overridden from
// config.json "upload_inflight_mb" at DLL init.
std::atomic<uint64_t> g_uploadInFlightCapBytes{24ull << 20};

// ── ParsePath ──────────────────────────────────────────────────────────────

bool CloudProviderBase::ParsePath(const std::string& path,
                                   uint32_t& accountId, uint32_t& appId,
                                   std::string& relFilename) {
    size_t s1 = path.find('/');
    size_t accountEnd = (s1 != std::string::npos) ? s1 : path.size();
    auto r1 = std::from_chars(path.data(), path.data() + accountEnd, accountId);
    if (r1.ec != std::errc{}) return false;
    if (r1.ptr != path.data() + accountEnd) return false;

    if (s1 == std::string::npos || s1 + 1 >= path.size()) {
        appId = kNoAppId;
        relFilename.clear();
        return true;
    }

    size_t s2 = path.find('/', s1 + 1);
    size_t appEnd = (s2 != std::string::npos) ? s2 : path.size();
    auto r2 = std::from_chars(path.data() + s1 + 1, path.data() + appEnd, appId);
    if (r2.ec != std::errc{}) return false;
    if (r2.ptr != path.data() + appEnd) return false;
    if (appId == kNoAppId) return false;  // reserved sentinel must not collide

    relFilename = (s2 != std::string::npos && s2 + 1 < path.size())
                  ? path.substr(s2 + 1) : std::string();
    return true;
}

// ── ThrottleApiCall & shared rate-limit coordination ───────────────────────

int CloudProviderBase::ParseRetryAfterMs(const HttpResp& resp) {
    auto it = resp.headers.find("retry-after");
    if (it == resp.headers.end() || it->second.empty()) return 0;
    const std::string& val = it->second;
    size_t pos = 0;
    while (pos < val.size() && (val[pos] == ' ' || val[pos] == '\t')) ++pos;
    int seconds = 0;
    auto r = std::from_chars(val.data() + pos, val.data() + val.size(), seconds);
    if (r.ec != std::errc{} || seconds <= 0) return 0;
    int ms = (seconds > 60) ? 60000 : seconds * 1000;
    return (std::max)(1000, ms);
}

bool CloudProviderBase::SleepInterruptible(int delayMs) {
    if (delayMs <= 0) return !IsShuttingDown();
    std::unique_lock<std::mutex> lock(m_cooldownMtx);
    bool stopped = m_cooldownCv.wait_for(
        lock, std::chrono::milliseconds(delayMs),
        [this] { return m_shuttingDown.load(std::memory_order_acquire); });
    return !stopped;
}

void CloudProviderBase::RecordRateLimit(const HttpResp& resp) {
    g_rateLimitHits.fetch_add(1, std::memory_order_relaxed);
    int consecutive = m_consecutiveRateLimits.fetch_add(1, std::memory_order_relaxed) + 1;
    uint64_t now = SteadyNowMs();
    m_lastRateLimitMs.store(now, std::memory_order_release);

    int cooldownMs = ParseRetryAfterMs(resp);
    if (cooldownMs <= 0) {
        int unit = m_backoffUnitMs.load(std::memory_order_relaxed);
        if (unit > 0) {
            int shift = (std::min)(consecutive - 1, 5);
            cooldownMs = (std::min)(30000, unit * (1 << shift));
        }
    }

    if (cooldownMs > 0) {
        uint64_t target = now + (uint64_t)cooldownMs;
        uint64_t cur = m_cooldownUntilMs.load(std::memory_order_acquire);
        while (target > cur &&
               !m_cooldownUntilMs.compare_exchange_weak(
                   cur, target, std::memory_order_acq_rel, std::memory_order_acquire)) {
        }
    }

    int minSpacing = MinApiSpacingMs();
    int maxSpacing = MaxApiSpacingMs();
    int curSpacing = m_adaptiveSpacingMs.load(std::memory_order_relaxed);
    if (curSpacing <= 0) curSpacing = minSpacing;
    int nextSpacing = (std::min)(maxSpacing, curSpacing * 2);
    m_adaptiveSpacingMs.store(nextSpacing, std::memory_order_relaxed);
}

void CloudProviderBase::RecordApiSuccess() {
    m_consecutiveRateLimits.store(0, std::memory_order_relaxed);
    int minSpacing = MinApiSpacingMs();
    int curSpacing = m_adaptiveSpacingMs.load(std::memory_order_relaxed);
    if (curSpacing > minSpacing) {
        m_adaptiveSpacingMs.store((std::max)(minSpacing, curSpacing - 10),
                                  std::memory_order_relaxed);
    }
}

bool CloudProviderBase::WasRecentlyRateLimited(int windowSeconds) const {
    uint64_t last = m_lastRateLimitMs.load(std::memory_order_acquire);
    if (last == 0) return false;
    uint64_t now = SteadyNowMs();
    return now >= last && (now - last) < (uint64_t)windowSeconds * 1000;
}

void CloudProviderBase::RequestSlot::Release() {
    if (!m_owner) return;
    CloudProviderBase* owner = m_owner;
    m_owner = nullptr;
    {
        std::lock_guard<std::mutex> lock(owner->m_inflightMtx);
        if (owner->m_inflightCount > 0) --owner->m_inflightCount;
    }
    owner->m_inflightCv.notify_one();
}

CloudProviderBase::RequestSlot CloudProviderBase::AcquireRequestSlot() {
    int maxConcurrent = MaxConcurrentRequests();
    if (maxConcurrent <= 0) return {};
    std::unique_lock<std::mutex> lock(m_inflightMtx);
    m_inflightCv.wait(lock, [this, maxConcurrent] {
        return m_inflightCount < maxConcurrent ||
               m_shuttingDown.load(std::memory_order_acquire);
    });
    if (m_shuttingDown.load(std::memory_order_acquire)) return {};
    ++m_inflightCount;
    return RequestSlot(this);
}

void CloudProviderBase::ResetRateLimitState() {
    m_shuttingDown.store(false, std::memory_order_release);
    m_cooldownUntilMs.store(0, std::memory_order_release);
    m_lastRateLimitMs.store(0, std::memory_order_release);
    m_consecutiveRateLimits.store(0, std::memory_order_relaxed);
    m_adaptiveSpacingMs.store(MinApiSpacingMs(), std::memory_order_relaxed);
    m_lastApiCallTick.store(0, std::memory_order_release);
}

void CloudProviderBase::ThrottleApiCall() {
    if (IsShuttingDown()) return;
    int spacing = m_adaptiveSpacingMs.load(std::memory_order_relaxed);
    if (spacing <= 0) spacing = MinApiSpacingMs();

    uint64_t desired, last;
    do {
        last = m_lastApiCallTick.load(std::memory_order_acquire);
        uint64_t now = SteadyNowMs();
        uint64_t cooldown = m_cooldownUntilMs.load(std::memory_order_acquire);
        uint64_t earliest = (now < cooldown) ? cooldown : now;
        desired = (last != 0 && earliest < last + (uint64_t)spacing)
                      ? (last + (uint64_t)spacing)
                      : earliest;
    } while (!m_lastApiCallTick.compare_exchange_weak(last, desired,
                std::memory_order_acq_rel, std::memory_order_acquire));
    uint64_t now = SteadyNowMs();
    if (now < desired)
        SleepInterruptible((int)(desired - now));
}

// ── Token lifecycle ────────────────────────────────────────────────────────

bool CloudProviderBase::LoadTokens() {
    if (!m_tokenStore) {
        LOG("%s LoadTokens: no token store configured", LogTag());
        return false;
    }
    auto content = m_tokenStore->Read(m_tokenPath);
    if (content.empty()) {
        // Token store already logged the specific error
        return false;
    }
    auto j = Json::Parse(content);
    m_tok.access = j["access_token"].str();
    m_tok.refresh = j["refresh_token"].str();
    m_tok.expiresAt = j["expires_at"].integer();
    if (m_tok.refresh.empty()) {
        LOG("%s LoadTokens: token file exists but refresh_token is empty/missing", LogTag());
        return false;
    }
    return true;
}

bool CloudProviderBase::SaveTokens() {
    if (!m_tokenStore) return false;
    auto obj = Json::Object();
    obj.objVal["access_token"] = Json::String(m_tok.access);
    obj.objVal["refresh_token"] = Json::String(m_tok.refresh);
    obj.objVal["expires_at"] = Json::Number((double)m_tok.expiresAt);

    std::string json = Json::Stringify(obj);
    if (!m_tokenStore->Write(m_tokenPath, json)) {
        LOG("%s WARNING: SaveTokens failed (write error)", LogTag());
        return false;
    }
    return true;
}

bool CloudProviderBase::TokenValid() const {
    return !m_tok.access.empty() && (int64_t)time(nullptr) < m_tok.expiresAt - 60;
}

bool CloudProviderBase::RefreshAccessToken() {
    std::string refreshTok;
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        refreshTok = m_tok.refresh;
    }

    std::string body = BuildRefreshBody(refreshTok);
    auto r = Request("POST", TokenEndpointHost(), TokenEndpointPath(), body,
                     {"Content-Type: application/x-www-form-urlencoded"});
    if (r.status != 200) {
        LOG("%s Token refresh failed: HTTP %d", LogTag(), r.status);
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_lastRefreshFailTime = (int64_t)time(nullptr);
        }
        if (m_authFailureCb) m_authFailureCb(AuthFailureName());
        return false;
    }
    auto j = Json::Parse(r.body);
    std::string newAccess = j["access_token"].str();
    if (newAccess.empty()) {
        LOG("%s Token refresh response missing access_token", LogTag());
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_lastRefreshFailTime = (int64_t)time(nullptr);
        }
        if (m_authFailureCb) m_authFailureCb(AuthFailureName());
        return false;
    }
    int64_t expiresIn = j["expires_in"].integer();
    auto newRefresh = j["refresh_token"].str();

    std::lock_guard<std::mutex> lock(m_mtx);
    m_tok.access = std::move(newAccess);
    m_tok.expiresAt = (int64_t)time(nullptr) + expiresIn;
    if (!newRefresh.empty()) m_tok.refresh = std::move(newRefresh);
    if (!SaveTokens()) {
        LOG("%s WARNING: rotated refresh token may be lost if process crashes!", LogTag());
    }
    m_lastRefreshFailTime = 0;
    LOG("%s Token refreshed, valid for %lld s", LogTag(), (long long)expiresIn);
    return true;
}

std::string CloudProviderBase::GetAccessToken() {
    std::unique_lock<std::mutex> lock(m_mtx);

    if (TokenValid()) return m_tok.access;
    if (m_tok.refresh.empty()) {
        LOG("%s GetAccessToken: no refresh token", LogTag());
        if (m_authFailureCb) m_authFailureCb(AuthFailureName());
        return {};
    }

    if (m_refreshing) {
        if (!m_refreshCv.wait_for(lock, std::chrono::seconds(30),
                                   [this] { return !m_refreshing; })) {
            LOG("%s GetAccessToken: timed out waiting for in-flight refresh", LogTag());
            return {};
        }
        if (TokenValid()) return m_tok.access;
        LOG("%s GetAccessToken: other thread refresh failed", LogTag());
        return {};
    }

    if (m_lastRefreshFailTime > 0 &&
        (int64_t)time(nullptr) - m_lastRefreshFailTime < REFRESH_BACKOFF_SECS) {
        LOG("%s GetAccessToken: in backoff period", LogTag());
        return {};
    }

    m_refreshing = true;
    lock.unlock();

    bool ok = RefreshAccessToken();

    lock.lock();
    m_refreshing = false;
    m_refreshCv.notify_all();

    if (!ok) return {};
    return m_tok.access;
}

// ── Transport delegation ───────────────────────────────────────────────────

HttpResp CloudProviderBase::Request(const char* method, const char* host,
                                     const std::string& path,
                                     const std::string& body,
                                     const std::vector<std::string>& hdrs) {
    if (!m_transport || !m_transport->IsReady()) return {};
    return m_transport->Request(method, host, path, body, hdrs);
}

HttpResp CloudProviderBase::RequestUrl(const char* method, const std::string& fullUrl,
                                        const std::string& body,
                                        const std::vector<std::string>& hdrs) {
    if (!m_transport || !m_transport->IsReady()) return {};
    return m_transport->RequestUrl(method, fullUrl, body, hdrs);
}

HttpResp CloudProviderBase::AuthenticatedGetWithRedirect(const std::string& path) {
    auto token = GetAccessToken();
    if (token.empty()) return {};
    if (!m_transport || !m_transport->IsReady()) return {};

    ThrottleApiCall();
    std::string authHeader = "Authorization: Bearer " + token;
    return m_transport->AuthenticatedGetWithRedirect(ApiHost(), path, authHeader);
}

// ── API request with retry ─────────────────────────────────────────────────

HttpResp CloudProviderBase::ApiGet(const std::string& path) {
    return ApiRequest("GET", path, {}, {});
}

HttpResp CloudProviderBase::ApiRequest(const char* method, const std::string& path,
                                        const std::string& body,
                                        const std::string& contentType) {
    // Exponential backoff with jitter: base 1s, factor 2x, up to 5 attempts.
    // Retries on rate-limit (429 / 403+rateLimitExceeded) AND timeout (HTTP 0).
    static constexpr int kMaxAttempts = 5;
    static thread_local std::mt19937 rng{std::random_device{}()};

    HttpResp lastResp;
    bool lastAttemptRateLimited = false;
    static constexpr int kRateLimitMultipliers[] = {1, 3, 7, 15};
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        if (IsShuttingDown()) return lastResp;
        if (attempt > 0) {
            int unit = m_backoffUnitMs.load(std::memory_order_relaxed);
            int mult = lastAttemptRateLimited
                           ? kRateLimitMultipliers[(std::min)(attempt - 1, 3)]
                           : (1 << (attempt - 1));
            int baseMs = unit * mult; // RL: 1s, 3s, 7s, 15s; timeout: 1s, 2s, 4s, 8s
            int jitter = (baseMs > 1) ? std::uniform_int_distribution<int>(0, baseMs / 2)(rng) : 0;
            int delayMs = baseMs + jitter;
            if (delayMs > 0) {
                LOG("%s Backoff %s %s: attempt %d, waiting %dms",
                    LogTag(), method, path.c_str(), attempt + 1, delayMs);
                if (!SleepInterruptible(delayMs)) return lastResp;
            }
        }
        auto token = GetAccessToken();
        if (token.empty()) {
            LOG("%s ApiRequest: no access token for %s %s", LogTag(), method, path.c_str());
            return {};
        }
        ThrottleApiCall();
        if (IsShuttingDown()) return lastResp;
        std::vector<std::string> hdrs = {"Authorization: Bearer " + token};
        if (!contentType.empty())
            hdrs.push_back("Content-Type: " + contentType);
        {
            auto slot = AcquireRequestSlot();
            if (MaxConcurrentRequests() > 0 && IsShuttingDown()) return lastResp;
            lastResp = Request(method, ApiHost(), path, body, hdrs);
        }
        // A rejected TLS handshake or untrusted certificate fails identically on every attempt.
        if (lastResp.tlsFailure) {
            LOG("%s TLS failure for %s %s, not retrying", LogTag(), method, path.c_str());
            return lastResp;
        }
        bool rateLimited = IsRateLimited(lastResp.status, lastResp.body);
        bool timedOut = (lastResp.status == 0);
        if (!rateLimited && !timedOut) {
            if (lastResp.status >= 200 && lastResp.status < 300)
                RecordApiSuccess();
            return lastResp;
        }
        lastAttemptRateLimited = rateLimited;
        if (rateLimited)
            RecordRateLimit(lastResp);
        if (rateLimited && attempt == 0 && !lastResp.body.empty()) {
            LOG("%s Rate limited (%s attempt 1, HTTP %d): %s",
                LogTag(), method, lastResp.status,
                SanitizeBodySnippet(lastResp.body).c_str());
        } else {
            LOG("%s %s (%s attempt %d, HTTP %d), retrying",
                LogTag(), rateLimited ? "Rate limited" : "Timeout",
                method, attempt + 1, lastResp.status);
        }
    }
    LOG("%s Retries exhausted for %s %s (HTTP %d)", LogTag(), method, path.c_str(), lastResp.status);
    return lastResp;
}

// ── Init / Shutdown / IsAuthenticated ──────────────────────────────────────

bool CloudProviderBase::InitSession(const std::string& tokenPath) {
    m_tokenPath = tokenPath;

    m_tokenStore = CreateTokenStore();
    m_transport = CreateHttpTransport(LogTag());

    if (!m_transport->Init()) {
        LOG("%s Transport init failed", LogTag());
        return false;
    }

    if (LoadTokens()) {
        LOG("%s Tokens loaded from %s", LogTag(), tokenPath.c_str());
    } else {
        LOG("%s No tokens at %s -- authenticate via the CloudRedirect UI",
            LogTag(), tokenPath.c_str());
    }
    return true;
}

bool CloudProviderBase::Init(const std::string& configPath) {
    if (m_initialized) return true;
    ResetRateLimitState();
    m_initialized = InitSession(configPath);
    if (m_initialized)
        LOG("%s Initialized (tokens: %s)", ProviderTag(), configPath.c_str());
    else
        LOG("%s Init failed", ProviderTag());
    return m_initialized;
}

void CloudProviderBase::InitForTest(std::unique_ptr<IHttpTransport> transport,
                                    std::unique_ptr<ITokenStore> tokenStore,
                                    const std::string& tokenPath) {
    ResetRateLimitState();
    m_tokenPath = tokenPath;
    m_transport = std::move(transport);
    m_tokenStore = std::move(tokenStore);
    if (m_transport) m_transport->Init();
    LoadTokens();
    m_initialized = true;
}

void CloudProviderBase::SetBackoffUnitMsForTest(int ms) {
    m_backoffUnitMs.store(ms, std::memory_order_relaxed);
}

void CloudProviderBase::Shutdown() {
    m_shuttingDown.store(true, std::memory_order_release);
    m_initialized = false;
    m_cooldownCv.notify_all();
    m_inflightCv.notify_all();
    // Transport stays alive until unique_ptr destructor (after inflight drain).
    LOG("%s Shutdown", ProviderTag());
}

bool CloudProviderBase::IsAuthenticated() const {
    std::lock_guard<std::mutex> lock(m_mtx);
    return m_initialized && !m_tok.refresh.empty();
}
