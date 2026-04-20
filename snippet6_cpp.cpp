namespace searcher {

using Clock = std::chrono::steady_clock;

struct BundleMetrics {
    uint64_t submitted{0};
    uint64_t landed{0};
    std::vector<int64_t> latencies_us;

    void record(bool success, int64_t elapsed_us) {
        ++submitted;
        if (success) ++landed;
        latencies_us.push_back(elapsed_us);
        if (latencies_us.size() > 4096) {
            latencies_us.erase(latencies_us.begin(),
                               latencies_us.begin() + 1024);
        }
    }

    double landing_bps() const {
        if (submitted == 0) return 0.0;
        return 10000.0 * static_cast<double>(landed)
                       / static_cast<double>(submitted);
    }

    int64_t p50() const { return percentile(0.50); }
    int64_t p99() const { return percentile(0.99); }

private:
    int64_t percentile(double q) const {
        if (latencies_us.empty()) return 0;
        auto sorted = latencies_us;
        const size_t idx = static_cast<size_t>(q * (sorted.size() - 1));
        std::nth_element(sorted.begin(), sorted.begin() + idx, sorted.end());
        return sorted[idx];
    }
};

class Searcher {
public:
    Searcher(const std::string& endpoint)
        : channel_(grpc::CreateChannel(endpoint, grpc::SslCredentials({})))
        , auth_(jito::auth::AuthService::NewStub(channel_))
        , srch_(jito::searcher::SearcherService::NewStub(channel_))
    {}

    bool authenticate(const solana::Keypair& kp) {
        jito::auth::GenerateAuthChallengeRequest cr;
        cr.set_role(jito::auth::SEARCHER);
        cr.set_pubkey(kp.pubkey_bytes().data(), 32);

        jito::auth::GenerateAuthChallengeResponse cres;
        grpc::ClientContext ctx1;
        ctx1.set_deadline(Clock::now() + std::chrono::seconds(3));
        auto st = auth_->GenerateAuthChallenge(&ctx1, cr, &cres);
        if (!st.ok()) {
            fprintf(stderr, "[auth] challenge rpc: %s\n",
                    st.error_message().c_str());
            return false;
        }

        const std::string payload = kp.pubkey_base58() + "-" + cres.challenge();
        const auto sig = kp.sign(payload);

        jito::auth::GenerateAuthTokensRequest tr;
        tr.set_challenge(cres.challenge());
        tr.set_client_pubkey(kp.pubkey_bytes().data(), 32);
        tr.set_signed_challenge(sig.data(), sig.size());

        jito::auth::GenerateAuthTokensResponse tres;
        grpc::ClientContext ctx2;
        ctx2.set_deadline(Clock::now() + std::chrono::seconds(3));
        st = auth_->GenerateAuthTokens(&ctx2, tr, &tres);
        if (!st.ok() || !tres.has_access_token()) {
            fprintf(stderr, "[auth] token rpc: %s\n",
                    st.error_message().c_str());
            return false;
        }

        bearer_ = "Bearer " + tres.access_token().value();
        return true;
    }

    std::optional<std::string> submit(
        const std::vector<std::vector<uint8_t>>& txs,
        int64_t* out_rtt_us)
    {
        jito::searcher::SendBundleRequest req;
        auto* b = req.mutable_bundle();
        for (const auto& tx : txs) {
            b->add_packets()->set_data(tx.data(), tx.size());
        }

        grpc::ClientContext ctx;
        ctx.AddMetadata("authorization", bearer_);
        ctx.set_deadline(Clock::now() + std::chrono::milliseconds(500));

        jito::searcher::SendBundleResponse res;
        const auto t0 = Clock::now();
        const auto st = srch_->SendBundle(&ctx, req, &res);
        const auto t1 = Clock::now();

        if (out_rtt_us) {
            *out_rtt_us = std::chrono::duration_cast<
                std::chrono::microseconds>(t1 - t0).count();
        }
        if (!st.ok()) {
            fprintf(stderr, "[send] %s\n", st.error_message().c_str());
            return std::nullopt;
        }
        return res.uuid();
    }

    bool verify_landed(const std::vector<std::string>& sigs,
                       solana::RpcClient& rpc,
                       int rounds = 6)
    {
        for (int i = 0; i < rounds; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1500));
            const auto statuses = rpc.get_signature_statuses(sigs);
            for (const auto& s : statuses) {
                if (s.has_value() && !s->err.has_value()) return true;
            }
        }
        return false;
    }

    const BundleMetrics& metrics() const { return metrics_; }
    BundleMetrics& metrics() { return metrics_; }

private:
    std::shared_ptr<grpc::Channel> channel_;
    std::unique_ptr<jito::auth::AuthService::Stub> auth_;
    std::unique_ptr<jito::searcher::SearcherService::Stub> srch_;
    std::string bearer_;
    BundleMetrics metrics_;
};

inline void fire(Searcher& s,
                 const std::vector<std::vector<uint8_t>>& txs,
                 const std::vector<std::string>& sigs,
                 solana::RpcClient& rpc)
{
    int64_t rtt = 0;
    auto uuid = s.submit(txs, &rtt);
    if (!uuid) return;
    fprintf(stdout, "bundle=%s rtt=%ldus\n", uuid->c_str(), rtt);
    const auto landed = s.verify_landed(sigs, rpc);
    s.metrics().record(landed, rtt);
    fprintf(stdout, "  landed=%d bps=%.0f p50=%ld p99=%ld\n",
            landed ? 1 : 0,
            s.metrics().landing_bps(),
            s.metrics().p50(),
            s.metrics().p99());
}

}  // namespace searcher
