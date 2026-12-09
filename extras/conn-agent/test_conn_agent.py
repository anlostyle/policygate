"""Unit tests for conn-agent: ctnetlink binary parser, /proc/net/nf_conntrack fallback, ss+mnt_ns host matching, /resolve HTTP endpoint."""
from __future__ import annotations

import json
import socket
import struct
import threading
import urllib.request

from app import (
    CTA_IP_V4_DST,
    CTA_IP_V4_SRC,
    CTA_PROTO_DST_PORT,
    CTA_PROTO_NUM,
    CTA_PROTO_SRC_PORT,
    CTA_TUPLE_IP,
    CTA_TUPLE_ORIG,
    CTA_TUPLE_PROTO,
    CTA_TUPLE_REPLY,
    IPCTNL_MSG_CT_NEW,
    NFNL_SUBSYS_CTNETLINK,
    NLMSG_DONE,
    ConnAgent,
    ContainerInfo,
    _align4,
    make_http_server,
    parse_ctnetlink_messages,
    parse_proc_nf_conntrack,
    parse_ss_output,
)


def _nlattr(attr_type: int, payload: bytes) -> bytes:
    nla_len = 4 + len(payload)
    padded_len = _align4(nla_len)
    return struct.pack("=HH", nla_len, attr_type) + payload + (b"\x00" * (padded_len - nla_len))


def _build_tuple_attr(
    outer_type: int,
    proto_num: int,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
) -> bytes:
    ip_nested = _nlattr(CTA_IP_V4_SRC, socket.inet_aton(src_ip)) + _nlattr(
        CTA_IP_V4_DST, socket.inet_aton(dst_ip)
    )
    proto_nested = (
        _nlattr(CTA_PROTO_NUM, struct.pack("B", proto_num))
        + _nlattr(CTA_PROTO_SRC_PORT, struct.pack("!H", src_port))
        + _nlattr(CTA_PROTO_DST_PORT, struct.pack("!H", dst_port))
    )
    body = _nlattr(CTA_TUPLE_IP | 0x8000, ip_nested) + _nlattr(CTA_TUPLE_PROTO | 0x8000, proto_nested)
    return _nlattr(outer_type | 0x8000, body)


def _build_ct_packet(
    proto_num: int,
    orig_src: tuple[str, int],
    orig_dst: tuple[str, int],
    reply_src: tuple[str, int],
    reply_dst: tuple[str, int],
    include_done: bool = True,
) -> bytes:
    nfgen = struct.pack("=BBH", socket.AF_INET, 0, 0)
    attrs = _build_tuple_attr(CTA_TUPLE_ORIG, proto_num, orig_src[0], orig_dst[0], orig_src[1], orig_dst[1]) + (
        _build_tuple_attr(CTA_TUPLE_REPLY, proto_num, reply_src[0], reply_dst[0], reply_src[1], reply_dst[1])
    )
    payload = nfgen + attrs
    mlen = 16 + len(payload)
    msg_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW
    pkt = struct.pack("=IHHII", mlen, msg_type, 0, 1, 0) + payload
    if include_done:
        pkt += struct.pack("=IHHII", 16, NLMSG_DONE, 0, 1, 0)
    return pkt


def test_parse_ctnetlink_binary_packet():
    pkt = _build_ct_packet(
        proto_num=6,
        orig_src=("172.18.0.5", 45123),
        orig_dst=("1.1.1.1", 443),
        reply_src=("1.1.1.1", 443),
        reply_dst=("192.168.1.50", 51234),
    )
    entries, saw_done, err = parse_ctnetlink_messages(pkt)
    assert err is None
    assert saw_done is True
    assert len(entries) == 1
    e = entries[0]
    assert e.orig.proto == "tcp"
    assert e.orig.src_ip == "172.18.0.5"
    assert e.orig.src_port == 45123
    assert e.orig.dst_ip == "1.1.1.1"
    assert e.orig.dst_port == 443
    assert e.reply.dst_ip == "192.168.1.50"
    assert e.reply.dst_port == 51234


def test_parse_proc_nf_conntrack_fallback():
    sample = (
        "ipv4     2 tcp      6 431999 ESTABLISHED src=172.17.0.9 dst=104.18.32.47 sport=39000 dport=443 "
        "src=104.18.32.47 dst=192.168.1.10 sport=443 dport=39000 [ASSURED] mark=0 use=1\n"
        "ipv4     2 udp      17 29 src=172.17.0.4 dst=8.8.8.8 sport=53001 dport=53 "
        "src=8.8.8.8 dst=192.168.1.10 sport=53 dport=53001 mark=0 use=1\n"
    )
    entries = parse_proc_nf_conntrack(sample)
    assert len(entries) == 2
    assert entries[0].orig.proto == "tcp"
    assert entries[0].orig.src_ip == "172.17.0.9"
    assert entries[0].reply.dst_ip == "192.168.1.10"
    assert entries[0].reply.dst_port == 39000
    assert entries[1].orig.proto == "udp"
    assert entries[1].orig.dst_port == 53


def test_ss_and_mnt_ns_host_matching():
    agent = ConnAgent(host_label="docker-host-1", host_ip="192.168.1.50")
    cd2 = ContainerInfo(id="abc123", name="clouddrive2", network_mode="host", mnt_ns="mnt:[4026534184]")
    agent.set_container_index_for_test(mnt_ns_map={"mnt:[4026534184]": cd2})

    # Stub _read_mnt_ns to simulate /proc/{pid}/ns/mnt
    ns_by_pid = {4164321: "mnt:[4026534184]", 9999: "mnt:[4026533287]"}
    agent._read_mnt_ns = lambda pid: ns_by_pid.get(pid, "")  # type: ignore[method-assign]

    ss_sample = (
        'tcp ESTAB 0 0 192.168.1.50:49102 142.250.72.14:443 users:(("clouddrive",pid=4164321,fd=88))\n'
        'udp UNCONN 0 0 0.0.0.0:34489 0.0.0.0:* users:(("clouddrive",pid=4164321,fd=65))\n'
        'tcp ESTAB 0 0 192.168.1.50:22 192.168.1.88:55111 users:(("sshd",pid=9999,fd=4))\n'
    )
    rows = parse_ss_output(ss_sample)
    assert len(rows) == 3

    matched = agent.ingest_ss_output(ss_sample)
    assert matched == 2

    res = agent.resolve_connections(
        [
            {"key": "c1", "proto": "tcp", "src_ip": "192.168.1.50", "src_port": 49102, "dst_ip": "142.250.72.14", "dst_port": 443},
            {"key": "c2", "proto": "udp", "src_ip": "192.168.1.50", "src_port": 34489, "dst_ip": "8.8.8.8", "dst_port": 53},
            {"key": "c3", "proto": "tcp", "src_ip": "192.168.1.50", "src_port": 22, "dst_ip": "192.168.1.88", "dst_port": 55111},
        ]
    )
    assert res["c1"] == {"host": "docker-host-1", "container": "clouddrive2", "mode": "host"}
    assert res["c2"] == {"host": "docker-host-1", "container": "clouddrive2", "mode": "host"}
    assert "c3" not in res


def test_http_resolve_and_health_endpoints():
    agent = ConnAgent(host_label="docker-host-1", host_ip="192.168.1.50")
    emby = ContainerInfo(id="emb001", name="emby", network_mode="emby_default", ips=["172.20.0.3"])
    br0_mp = ContainerInfo(id="mp001", name="moviepilot-v2", network_mode="br0", ips=["192.168.1.40"])
    agent.set_container_index_for_test(bridge_ip_map={"172.20.0.3": emby, "192.168.1.40": br0_mp})

    pkt = _build_ct_packet(
        proto_num=6,
        orig_src=("172.20.0.3", 55001),
        orig_dst=("203.0.113.10", 443),
        reply_src=("203.0.113.10", 443),
        reply_dst=("192.168.1.50", 60001),
    )
    entries, _, _ = parse_ctnetlink_messages(pkt)
    assert agent.ingest_conntrack_entry(entries[0]) is True

    server = make_http_server(agent, host="127.0.0.1", port=0)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as r:
            health = json.loads(r.read().decode("utf-8"))
        assert health["status"] == "ok"
        assert health["host_label"] == "docker-host-1"
        assert health["bridge_cache_size"] == 2  # 5-tuple + 3-tuple keys

        req_body = json.dumps(
            {
                "connections": [
                    {
                        "key": "k-exact",
                        "proto": "tcp",
                        "src_ip": "192.168.1.50",
                        "src_port": 60001,
                        "dst_ip": "203.0.113.10",
                        "dst_port": 443,
                    },
                    {
                        "key": "k-fallback",
                        "proto": "tcp",
                        "src_ip": "192.168.1.50",
                        "src_port": 60001,
                        "dst_ip": "198.18.0.5",
                        "dst_port": 443,
                    },
                    {
                        "key": "k-br0",
                        "proto": "tcp",
                        "src_ip": "192.168.1.40",
                        "src_port": 44444,
                        "dst_ip": "1.1.1.1",
                        "dst_port": 443,
                    },
                ]
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/resolve",
            data=req_body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3) as r:
            body = json.loads(r.read().decode("utf-8"))
        assert body["results"]["k-exact"] == {"host": "docker-host-1", "container": "emby", "mode": "bridge"}
        assert body["results"]["k-fallback"] == {"host": "docker-host-1", "container": "emby", "mode": "bridge"}
        assert body["results"]["k-br0"] == {"host": "docker-host-1", "container": "moviepilot-v2", "mode": "br0"}
    finally:
        server.shutdown()
        server.server_close()
