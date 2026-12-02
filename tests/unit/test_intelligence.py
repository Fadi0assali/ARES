from intelligence.deduplication import asset_fingerprint, normalize_asset
from intelligence.change_detection import compare_snapshots
from intelligence.evidence import Evidence

def test_domain_and_url_normalization():
    assert normalize_asset("domain", "ExAmPle.COM.") == "example.com"
    assert normalize_asset("url", "HTTPS://Example.com:443/a#frag") == "https://example.com/a"
    assert asset_fingerprint("domain", "EXAMPLE.com") == asset_fingerprint("domain", "example.com.")

def test_snapshot_diff():
    result = {c.fingerprint: c.status for c in compare_snapshots(
        {"a": {"x": 1}, "b": {"x": 2}},
        {"a": {"x": 1}, "b": {"x": 3}, "c": {"x": 4}},
    )}
    assert result == {"a": "unchanged", "b": "changed", "c": "added"}

def test_evidence_integrity():
    item = Evidence.create("dns", "example.com", "test-fixture", {"A": ["192.0.2.1"]})
    assert item.verify()


def test_asset_graph_relationships():
    from intelligence.graph.asset_graph import AssetGraph
    graph = AssetGraph(":memory:")
    graph.add_edge("domain", "example.com", "ip", "93.184.216.34", "resolves_to", {"source": "dns"}, project="test")
    exported = graph.export()
    assert len(exported["nodes"]) == 2
    assert exported["edges"][0]["relation"] == "resolves_to"
    assert graph.neighbors("domain", "example.com", project="test")[0]["target"] == "test:ip:93.184.216.34"
    graph.close()


def test_asset_prioritization_is_explainable():
    from intelligence.prioritization.scorer import score_asset
    result = score_asset({"kind": "url", "value": "https://admin.example.com/login", "in_scope": True})
    assert result["priority"] == "high"
    assert any("keyword:admin" in reason for reason in result["reasons"])


def test_agent_only_proposes_passive_plugins():
    from ai.agents.orchestrator import ReconAgent
    agent = ReconAgent()
    proposals = agent.propose([{"kind": "domain", "value": "example.com", "in_scope": True}],
                              [{"name": "crtsh", "mode": "passive"}, {"name": "scanner", "mode": "active"}])
    assert proposals and all(p.mode == "passive" and p.requires_approval for p in proposals)
