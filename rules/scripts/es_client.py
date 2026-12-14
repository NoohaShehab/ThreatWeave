"""Read-only/API helper for local Elasticsearch 9.5.7 & Kibana 9.5.7 using Windows Credential Manager."""
import base64
import http.client
import json
import ssl
import subprocess

CA_PATH = r"D:\Elastic\elasticsearch-9.5.7\config\certs\http_ca.crt"
CRED_TARGET = "ES_LOCAL_elastic_https_localhost_9200"


def _get_password() -> str:
    ps = r"""
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class Cred {
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool CredRead(string target, int type, int flags, out IntPtr cred);
  [DllImport("advapi32.dll")]
  public static extern void CredFree(IntPtr cred);
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct CREDENTIAL {
    public int Flags; public int Type; public string TargetName; public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
    public int CredentialBlobSize; public IntPtr CredentialBlob; public int Persist;
    public int AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName;
  }
  public static string Get(string target){
    IntPtr p;
    if(!CredRead(target,1,0,out p)) return "";
    var c=(CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
    string pass = c.CredentialBlobSize>0 ? Marshal.PtrToStringUni(c.CredentialBlob, c.CredentialBlobSize/2) : "";
    CredFree(p); return pass;
  }
}
"@
[Cred]::Get('ES_LOCAL_elastic_https_localhost_9200')
"""
    r = subprocess.run(["powershell", "-ExecutionPolicy", "Bypass", "-Command", ps], capture_output=True, text=True)
    pw = (r.stdout or "").strip()
    if not pw:
        raise RuntimeError(f"Missing Windows credential: {CRED_TARGET}")
    return pw


class SiemClient:
    def __init__(self) -> None:
        self._pw = _get_password()
        self._auth = "Basic " + base64.b64encode(("elastic:" + self._pw).encode()).decode()
        self._ctx = ssl.create_default_context(cafile=CA_PATH)
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_REQUIRED

    def es(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPSConnection("127.0.0.1", 9200, context=self._ctx, timeout=30)
        hdrs = {"Authorization": self._auth, "Content-Type": "application/json"}
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        conn.close()
        try:
            return resp.status, json.loads(raw)
        except json.JSONDecodeError:
            return resp.status, {"raw": raw}

    def kb(self, method: str, path: str, body: dict | str | None = None, content_type: str = "application/json") -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", 5601, timeout=30)
        hdrs = {"Authorization": self._auth, "Content-Type": content_type, "kbn-xsrf": "true"}
        if body is None:
            payload = None
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        else:
            payload = json.dumps(body).encode("utf-8")
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        conn.close()
        try:
            return resp.status, json.loads(raw)
        except json.JSONDecodeError:
            return resp.status, {"raw": raw}
