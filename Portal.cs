// For BIT's wired SRun web portal. No browser cookies or downloaded code.
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Json = System.Collections.Generic.Dictionary<string,object>;

internal sealed class Wire {
    public string Id, Gateway, Ip, Name;
    public static Wire Find(string id = null, string gateway = null) {
        Wire found = null;
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces()) {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType != NetworkInterfaceType.Ethernet ||
                (id != null && id != nic.Id)) continue;
            var props = nic.GetIPProperties();
            foreach (var gw in props.GatewayAddresses) {
                string g = gw.Address.ToString();
                if (!g.StartsWith("10.") || (gateway != null && gateway != g)) continue;
                foreach (var a in props.UnicastAddresses) {
                    string ip = a.Address.ToString();
                    if (a.Address.AddressFamily != AddressFamily.InterNetwork || !ip.StartsWith("10.")) continue;
                    if (found != null) return null; // Ambiguous route. Do not guess.
                    found = new Wire { Id = nic.Id, Gateway = g, Ip = ip, Name = nic.Name };
                }
            }
        }
        return found;
    }
    public bool Same(Wire other) {
        return other != null && Id == other.Id && Gateway == other.Gateway && Ip == other.Ip;
    }
}

internal enum State { Unknown, Online, Offline }
internal enum Outcome { Accepted, Rejected, Uncertain, NoChallenge }
internal class Portal {
    const string Origin = "http://10.0.0.55";
    readonly Wire wire;
    public Portal(Wire w) { wire = w; }

    // Never follow an arbitrary redirect, send credentials via a proxy, or use a
    // pooled connection belonging to another adapter. Bound response sizes.
    protected virtual string Get(string path, bool page = false) {
        if (!wire.Same(Wire.Find(wire.Id, wire.Gateway))) throw new IOException();
        var req = (HttpWebRequest)WebRequest.Create(Origin + path);
        req.Proxy = null;
        req.AllowAutoRedirect = false;
        req.KeepAlive = false;
        req.Timeout = req.ReadWriteTimeout = 5000;
        req.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
        req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BIT-Wired/1.0";
        req.ServicePoint.BindIPEndPointDelegate = (point, remote, retry) => {
            if (retry > 0) throw new IOException();
            return new IPEndPoint(IPAddress.Parse(wire.Ip), 0);
        };
        using (var res = (HttpWebResponse)req.GetResponse()) {
            if (page && (int)res.StatusCode == 302) {
                var next = new Uri(req.RequestUri, res.Headers["Location"]);
                if (next.GetLeftPart(UriPartial.Authority) != Origin || next.UserInfo != "") throw new IOException();
                return "REDIRECT " + next.PathAndQuery;
            }
            if (res.StatusCode != HttpStatusCode.OK) throw new IOException();
            using (var sr = new StreamReader(res.GetResponseStream(), Encoding.UTF8)) {
                var chars = new char[page ? 131072 : 16384];
                int count = sr.ReadBlock(chars,0,chars.Length);
                if (count == chars.Length) throw new IOException();
                return new string(chars,0,count);
            }
        }
    }

    public string CheckPage() {
        string path = "/";
        for (int n = 0; n < 4; n++) {
            string s = Get(path, true);
            if (s.StartsWith("REDIRECT ")) {
                path = s.Substring(9);
                if (path != "/index_1.html" && !Regex.IsMatch(path, @"^/srun_portal_pc\?ac_id=\d{1,6}&theme=bit$"))
                    throw new InvalidDataException();
                continue;
            }
            string ac = Regex.Match(s, @"id=""ac_id""\s+value=""(\d{1,6})""").Groups[1].Value;
            if (ac == "" || path != "/srun_portal_pc?ac_id=" + ac + "&theme=bit" ||
                !s.Contains("北京理工大学") || !s.Contains("jquery.srun.portal.js") ||
                !s.Contains("id=\"user_ip\" value=\"" + wire.Ip + "\"") ||
                !s.Contains("id=\"login\"") || !s.Contains("id=\"password\"") ||
                s.Contains("id=\"otp\"") || s.Contains("id=\"cas_password\"")) throw new InvalidDataException();
            return ac;
        }
        throw new InvalidDataException();
    }

    static string Escape(string value) { return Uri.EscapeDataString(value); }
    static string Field(Json j, string key) {
        object v; return j.TryGetValue(key, out v) ? Convert.ToString(v) : "";
    }
    Json Request(string call, string parameters) {
        string path = "/cgi-bin/" + call + "?callback=bitCheck&_=" +
            (DateTime.UtcNow.Ticks - 621355968000000000L) / 10000 + parameters;
        var s = Get(path).Trim();
        var m = Regex.Match(s, @"\AbitCheck\((\{.*\})\);?\z",RegexOptions.Singleline);
        if (!m.Success) throw new InvalidDataException();
        return new JavaScriptSerializer { RecursionLimit = 8 }.Deserialize<Json>(m.Groups[1].Value);
    }
    public State Status() {
        var j = Request("rad_user_info","");
        string err = Field(j,"error"), ip = Field(j,"online_ip");
        if (err == "ok") return ip == wire.Ip ? State.Online : State.Unknown;
        if (ip != "" && ip != wire.Ip) return State.Unknown;
        switch (err.ToLowerInvariant()) {
            case "not_online_error": case "not_online": case "ip_not_online_error":
            case "notonlineerror": case "youarenotonline": return State.Offline;
            default: return State.Unknown;
        }
    }

    // Interoperate with the portal's SRBX1 wrapping of the login JSON.
    static uint[] Pack(string data, bool length) {
        uint[] words = new uint[(data.Length + 3) / 4 + (length ? 1 : 0)];
        for(int i = 0; i < data.Length; i++)
            words[i / 4] |= (uint)data[i] << (8 * (i % 4));
        if (length) words[words.Length-1] = (uint)data.Length;
        return words;
    }
    static string Info(string json, string challenge) {
        uint[] words = Pack(json,true), key = Pack(challenge,false);
        int count = words.Length;
        uint last = words[count-1], sum = 0;
        unchecked {
            for (int round = 6 + 52 / count; round > 0; round--) {
                sum += 0x9e3779b9u;
                int index = (int)((sum >> 2) & 3);
                for (int i = 0; i < count; i++) {
                    uint next = words[(i+1) % count];
                    uint mix = ((last >> 5) ^ (next << 2)) +
                         (((next >> 3) ^ (last << 4)) ^ (sum ^ next)) +
                         (key[(i & 3) ^ index] ^ last);
                    words[i] += mix;
                    last = words[i];
                }
            }
        }
        byte[] bytes = new byte[count*4];
        Buffer.BlockCopy(words,0,bytes,0,bytes.Length);
        const string regular = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const string srun = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";
        var encoded = new StringBuilder("{SRBX1}");
        foreach (char c in Convert.ToBase64String(bytes)) encoded.Append(c == '=' ? '=' : srun[regular.IndexOf(c)]);
        return encoded.ToString();
    }
    static string Hex(byte[] bytes) { return BitConverter.ToString(bytes).Replace("-","").ToLowerInvariant(); }
    static string Quote(string s) {
        if (Regex.IsMatch(s,@"[\x00-\x1F]")) throw new ArgumentException();
        return "\"" + s.Replace("\\","\\\\").Replace("\"","\\\"") + "\"";
    }
    internal static string LoginParameters(string user,string pass,string ip,string ac,string token) {
        string json = "{\"username\":" + Quote(user) + ",\"password\":" + Quote(pass) +
             ",\"ip\":" + Quote(ip) + ",\"acid\":" + Quote(ac) + ",\"enc_ver\":\"srun_bx1\"}";
        string info = Info(json,token), digest, check;
        using (var md5 = new HMACMD5(Encoding.UTF8.GetBytes(token)))
            digest = Hex(md5.ComputeHash(Encoding.UTF8.GetBytes(pass)));
        string fields = token + String.Join(token, new[] {user, digest, ac, ip, "200", "1", info});
        using (var sha = SHA1.Create()) check = Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(fields)));
        return "&action=login&username=" + Escape(user) + "&password=" + Escape("{MD5}"+digest) +
            "&ac_id=" + ac + "&ip=" + ip + "&chksum=" + check + "&info=" + Escape(info) +
            "&n=200&type=1&os=Windows%2010&name=Windows&double_stack=0&ignore=2";
    }
    public Outcome Login(string user, string pass, Func<bool> stopped) {
        string ac = CheckPage();
        if (stopped() || Status() != State.Offline) return Outcome.NoChallenge;
        var j = Request("get_challenge", "&username=" + Escape(user) + "&ip=" + wire.Ip);
        string token = Field(j,"challenge"), client = Field(j,"client_ip");
        if (Field(j,"error") != "ok") return Outcome.Rejected;
        if ((client != "" && client != wire.Ip) || !Regex.IsMatch(token,@"\A[a-zA-Z0-9]{16,128}\z"))
            return Outcome.NoChallenge;
        string args = LoginParameters(user,pass,wire.Ip,ac,token);
        if (stopped()) return Outcome.NoChallenge;
        try {
            var result = Request("srun_portal",args);
            return Field(result,"error") == "ok" || Field(result,"suc_msg") == "ip_already_online_error"
                ? Outcome.Accepted : Outcome.Rejected;
        } catch { return Outcome.Uncertain; }
    }
}
