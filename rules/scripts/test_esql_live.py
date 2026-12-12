"""Quick read-only verification of ES|QL queries across both Data Streams."""
import json
from es_client import SiemClient

client = SiemClient()
queries = {
    "N01_tcp_vertical_scan_debian": (
        "FROM logs-debian-default "
        "| WHERE @timestamp > NOW() - 24 hours "
        "| WHERE event.dataset == \"zeek.connection\" AND network.transport == \"tcp\" "
        "  AND zeek.connection.state IN (\"REJ\", \"S0\", \"RSTOS0\", \"SH\") "
        "| STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY source.ip, destination.ip, observer.name "
        "| WHERE distinct_ports >= 10"
    ),
    "N02_udp_vertical_scan_webserver": (
        "FROM logs-webserver-default "
        "| WHERE @timestamp > NOW() - 24 hours "
        "| WHERE event.dataset.keyword == \"zeek.connection\" AND network.transport.keyword == \"udp\" "
        "  AND zeek.connection.state.keyword == \"S0\" "
        "  AND NOT destination.port IN (53, 67, 68, 123, 1900, 5351, 5353, 5355) "
        "  AND NOT destination.ip.keyword LIKE \"224.*\" AND NOT destination.ip.keyword LIKE \"239.*\" "
        "  AND NOT destination.ip.keyword LIKE \"ff02::*\" "
        "| STATS distinct_ports = COUNT_DISTINCT(destination.port), total_conns = COUNT(*) BY source.ip.keyword, destination.ip.keyword, observer.name.keyword "
        "| WHERE distinct_ports >= 6"
    ),
    "W06_dvwa_login_bruteforce": (
        "FROM logs-webserver-default "
        "| WHERE @timestamp > NOW() - 24 hours "
        "| WHERE log_source.keyword == \"apache_access\" AND http.request.method.keyword == \"POST\" "
        "  AND url.original LIKE \"*login.php*\" AND http.response.status_code != 302 "
        "| STATS failed_attempts = COUNT(*) BY source.ip.keyword, url.original.keyword "
        "| WHERE failed_attempts >= 5"
    ),
    "W07_web_dir_enum": (
        "FROM logs-webserver-default "
        "| WHERE @timestamp > NOW() - 24 hours "
        "| WHERE log_source.keyword == \"apache_access\" AND http.response.status_code == 404 "
        "  AND NOT url.original LIKE \"*.css*\" AND NOT url.original LIKE \"*.js*\" AND NOT url.original LIKE \"*.png*\" AND NOT url.original LIKE \"*.ico*\" "
        "| STATS distinct_paths = COUNT_DISTINCT(url.original.keyword), total_404 = COUNT(*) BY source.ip.keyword "
        "| WHERE distinct_paths >= 15"
    ),
    "H01_ssh_brute_force_debian": (
        "FROM logs-debian-default "
        "| WHERE @timestamp > NOW() - 24 hours "
        "| WHERE log.syslog.appname IN (\"sshd\", \"sshd-session\") "
        "| GROK message \"(?:Failed password for (?:invalid user )?%{USERNAME:auth_user}|Invalid user %{USERNAME:auth_user}) from %{IP:src_ip} port %{INT}\" "
        "| WHERE src_ip IS NOT NULL "
        "| STATS failed_count = COUNT(*), targeted_users = COUNT_DISTINCT(auth_user) BY src_ip, host.name "
        "| WHERE failed_count >= 5"
    ),
}

for name, q in queries.items():
    st, res = client.es("POST", "/_query", {"query": q})
    if st == 200:
        print(f"OK   {name}: cols={[c['name'] for c in res.get('columns',[])]} rows={len(res.get('values',[]))} sample={res.get('values',[])[:3]}")
    else:
        print(f"FAIL {name} ({st}): {json.dumps(res)[:300]}")
