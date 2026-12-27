using System;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

internal sealed class Profile {
    static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"BIT-Wired-Reconnect");
    static readonly string FileName = Path.Combine(Folder,"profile.dat");
    public string Id, Gateway, User, Password;
    public static bool Exists { get { return File.Exists(FileName); } }
    public static void Forget() { File.Delete(FileName); }
    public void Save() {
        Directory.CreateDirectory(Folder);
        byte[] raw = Encoding.UTF8.GetBytes(String.Join("\n",Id,Gateway,User,Password));
        try {
            byte[] data = ProtectedData.Protect(raw,null,DataProtectionScope.CurrentUser);
            string tmp = Path.Combine(Folder, Guid.NewGuid().ToString("N")+".tmp");
            File.WriteAllBytes(tmp,data);
            if (Exists) File.Replace(tmp,FileName,null);
            else File.Move(tmp,FileName);
        } finally { Array.Clear(raw,0,raw.Length); }
    }
    public static Profile Load() {
        byte[] raw = ProtectedData.Unprotect(File.ReadAllBytes(FileName),null,DataProtectionScope.CurrentUser);
        try {
            string[] v = Encoding.UTF8.GetString(raw).Split('\n');
            if (v.Length != 4 || Array.Exists(v, s => s.Length == 0)) throw new InvalidDataException();
            return new Profile {Id=v[0],Gateway=v[1],User=v[2],Password=v[3]};
        } finally { Array.Clear(raw,0,raw.Length); }
    }
}

internal sealed class Watch {
    string offlineIp;
    int attempts;
    DateTime nextTry = DateTime.MinValue;
    DateTime lastAttempt = DateTime.MinValue;
    public bool Halted;
    public string Message;
    public int Set(string text, int seconds = 30) { Message = text; return seconds; }
    public int Halt(string text) { Halted = true; return Set(text,0); }
    public int Unknown() {
        offlineIp = null;
        return Set("认证服务无响应或页面不匹配，暂不登录。");
    }
    public int Tick(Func<bool> stopped) {
        try {
            var p = Profile.Load();
            Wire w = Wire.Find(p.Id,p.Gateway);
            if (w == null) {
                offlineIp = null;
                return Set("等待原有线网卡及网关。换网后请重新配置。");
            }
            return Poll(new Portal(w),w.Ip,p,stopped,DateTime.UtcNow);
        } catch (CryptographicException) { return Halt("无法读取本机凭据，请重新配置。"); }
          catch { return Unknown(); }
    }
    public int Poll(Portal site, string ip, Profile p, Func<bool> stopped, DateTime now) {
        State status = site.Status();
        if (status == State.Online) {
            offlineIp = null;
            if ((now - lastAttempt).TotalMinutes >= 10) { attempts = 0; nextTry = DateTime.MinValue; }
            return Set("校园网已认证，监测中。");
        }
        if (status != State.Offline) return Unknown();
        if (offlineIp != ip) {
            offlineIp = ip;
            return Set("检测到离线，5 秒后复查。",5);
        }
        if (now < nextTry) return Set("仍离线，等待冷却后重试。",15);
        if (attempts >= 3) return Halt("多次登录后仍离线，已暂停。请在浏览器检查校园网。");
        offlineIp = null;
        Outcome outcome = site.Login(p.User,p.Password,stopped);
        if (outcome == Outcome.NoChallenge) return Set("状态已变化或认证参数不匹配，稍后复查。");
        if (outcome == Outcome.Rejected) return Halt("认证被拒，已暂停。请检查密码、账号状态或网页提示。");
        lastAttempt = now;
        attempts++;
        nextTry = now.AddSeconds(attempts == 1 ? 60 : 180);
        return Set("已提交登录，5 秒后核对在线状态。",5);
    }
}

internal sealed class MonitorWindow : Form {
    readonly TextBox user = new TextBox(), password = new TextBox();
    readonly Label status = new Label(), detail = new Label();
    readonly Button save = new Button(), toggle = new Button(), forget = new Button();
    readonly NotifyIcon tray = new NotifyIcon();
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
    volatile bool stopped = true;
    bool busy, running;
    Watch watch;
    Label Line(string text,int y,int height) {
        var label = new Label { Text=text, AutoSize=false, Bounds=new Rectangle(24,y,482,height) };
        Controls.Add(label);
        return label;
    }
    void Place(Control c, int x,int y,int width,int height,string text) {
        c.SetBounds(x,y,width,height);
        c.Text = text;
        Controls.Add(c);
    }
    public MonitorWindow() {
        Text = "北理工有线校园网重连";
        Font = new Font("Microsoft YaHei UI",10);
        AutoScaleDimensions = new SizeF(96,96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(530,368);
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        BackColor = Color.White;
        Icon = SystemIcons.Application;
        var title = Line("有线校园网自动重连",18,34);
        title.Font = new Font(Font.FontFamily,14,FontStyle.Bold);
        Place(status,24,60,482,45,"未配置。请在连接学校有线网时输入上网账号和密码。");
        status.ForeColor = Color.FromArgb(14,84,119);
        Line("上网账号",115,26).Width = 100;
        Line("上网密码",157,26).Width = 100;
        Place(user,130,111,370,28,"");
        Place(password,130,153,370,28,"");
        password.UseSystemPasswordChar = true;
        user.MaxLength = 128; password.MaxLength = 256;
        user.BringToFront(); password.BringToFront();
        Place(save,24,202,164,37,"保存并启动");
        save.FlatStyle = FlatStyle.Flat;
        save.FlatAppearance.BorderSize = 0;
        save.ForeColor = Color.White;
        save.BackColor = Color.FromArgb(14,84,119);
        Place(toggle,199,202,142,37,"启动监测");
        Place(forget,352,202,148,37,"清除凭据");
        Place(detail,24,253,482,26,"仅在本机保存凭据，认证地址为 http://10.0.0.55");
        Line("每 30 秒检查一次。最小化到托盘可继续运行，关闭即退出。\n只在可信校园有线网使用。手动下线前请先暂停监测。",290,65);
        tray.Icon = Icon;
        tray.Text = Text;
        tray.DoubleClick += delegate { RestoreWindow(); };
        var menu = new ContextMenuStrip();
        menu.Items.Add("打开",null,delegate { RestoreWindow(); });
        menu.Items.Add("退出",null,delegate { Close(); });
        tray.ContextMenuStrip = menu;
        Resize += delegate {
            if (WindowState == FormWindowState.Minimized) { tray.Visible = true; Hide(); }
        };
        FormClosing += delegate { stopped = true; timer.Stop(); tray.Visible = false; tray.Dispose(); };
        save.Click += async delegate { await Configure(); };
        toggle.Click += delegate {
            if (running) { Pause("监测已暂停。"); }
            else if (!busy && Profile.Exists) BeginWatch();
        };
        forget.Click += delegate {
            if (MessageBox.Show("清除本机保存的校园网账号和密码？","清除凭据",MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            try {
                Profile.Forget(); user.Clear(); password.Clear();
                status.Text = "已清除凭据。";
            } catch { status.Text = "清除失败，请检查本地文件权限。"; }
            Buttons();
        };
        timer.Tick += async delegate { await Check(); };
        Shown += delegate { if (Profile.Exists) BeginWatch(); else Buttons(); };
    }
    void RestoreWindow() {
        Show(); WindowState = FormWindowState.Normal; Activate(); tray.Visible = false;
    }
    void Buttons() {
        save.Enabled = user.Enabled = password.Enabled = !running && !busy;
        save.BackColor = save.Enabled ? Color.FromArgb(14,84,119) : Color.WhiteSmoke;
        forget.Enabled = !busy && !running && Profile.Exists;
        toggle.Enabled = running || (!busy && Profile.Exists);
        toggle.Text = running ? "暂停监测" : "启动监测";
        save.Text = Profile.Exists ? "更新并启动" : "保存并启动";
    }
    async Task Configure() {
        string name = user.Text.Trim(), secret = password.Text;
        if (name.Length == 0 || secret.Length == 0 || name.Contains("\n") || secret.Contains("\n")) {
            status.Text = "请输入账号和密码。"; return;
        }
        busy = true; Buttons(); status.Text = "正在核对有线网卡和认证页面…";
        try {
            var w = await Task.Run(() => {
                var a = Wire.Find();
                if (a == null) throw new IOException();
                new Portal(a).CheckPage();
                return a;
            });
            if (IsDisposed || Disposing) return;
            new Profile {Id=w.Id,Gateway=w.Gateway,User=name,Password=secret}.Save();
            user.Clear(); password.Clear();
            detail.Text = "已绑定 " + w.Name + "，网关 " + w.Gateway + "。凭据已加密保存在本机。";
            busy = false; BeginWatch();
        } catch {
            if (!IsDisposed) status.Text = "配置失败。请检查有线连接、认证页面和本机保存权限。";
        } finally { busy = false; if (!IsDisposed) Buttons(); }
    }
    void BeginWatch() {
        stopped = false; running = true; watch = new Watch();
        status.Text = "正在检查认证状态…";
        Buttons(); timer.Interval = 100; timer.Start();
    }
    void Pause(string message) {
        stopped = true; running = false; timer.Stop(); status.Text = message; Buttons();
    }
    async Task Check() {
        timer.Stop();
        if (busy || stopped) return;
        busy = true; Buttons();
        int next = await Task.Run(() => watch.Tick(() => stopped));
        if (IsDisposed || Disposing) return;
        busy = false; Buttons();
        if (stopped) return;
        if (watch.Halted) {
            Pause(watch.Message);
            if (tray.Visible) tray.ShowBalloonTip(8000,Text,watch.Message,ToolTipIcon.Warning);
            return;
        }
        status.Text = watch.Message + "    " + DateTime.Now.ToString("HH:mm:ss");
        timer.Interval = next * 1000; timer.Start();
    }
    [STAThread]
    public static void Main() {
        bool owner;
        using (var single = new Mutex(true,@"Local\BIT_Wired_Reconnect_1",out owner)) {
            if (!owner) { MessageBox.Show("程序已运行，请查看任务栏或系统托盘。"); return; }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MonitorWindow());
        }
    }
}
