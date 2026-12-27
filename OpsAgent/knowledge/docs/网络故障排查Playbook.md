# 网络故障排查 Playbook

> 从物理到应用逐层收敛；先拿 network-detail 探针数据再动手。

## 1. 完全断网（连不上任何东西）

- 网卡状态：ipconfig /all 看有没有有效 IPv4/网关；媒体已断开=网线/WiFi/驱动层。
- WiFi：netsh wlan show interfaces 看信号与SSID；企业网 802.1x 认证失败在事件日志 Wired-AutoConfig。
- ping 网关 → 不通=二层问题（交换机口/网卡/驱动）；通 → ping 公网 IP（223.5.5.5）→ 不通=路由/上游；通 → nslookup 域名 → 不通=DNS。

## 2. DNS 类（"网页打不开但微信能用"）

- nslookup 对比：内网 DNS vs 223.5.5.5；hosts 劫持看 %SystemRoot%\System32\drivers\etc\hosts 有无异常条目（network-detail 探针已抓）。
- 代理是重灾区：WinHTTP 代理（netsh winhttp show proxy）、WinINET 代理（注册表 Internet Settings）、PAC 脚本。员工装过"加速器/VPN"残留代理配置的极常见。
- 解析出 127.0.0.1 或明显错误 IP → 劫持/广告软件。

## 3. 慢

- 网卡协商速率（1G 变 100M=网线/口问题）；半双工。
- WLAN 信号弱/信道拥挤；省电模式关 WiFi → 设备管理器电源管理（只读查询注册表确认）。
- DNS 解析慢 vs 连接慢 vs 传输慢，分段计时定位。
- pathping -n 到目标看丢包在哪一跳（公司出口 or 运营商 or 目标站）。

## 4. 只有个别应用不通

- 端口被防火墙/准入拦：netsh advfirewall show allprofiles 看策略；企业准入弹窗被关=认证失效。
- 应用走代理失败（上面 2 的代理残留）；证书时间不对（time-sync 探针）导致 TLS 全失败。
- 4227 事件=临时端口耗尽，某进程疯狂建连接（netstat -ano 找 TOP 进程）。

## 5. 服务器/共享不通

- SMB：445 可达性、共享列表（shares 探针）、凭据过期（事件 4625）。
- 域环境：GPO 下发的代理/防火墙策略与本地修改冲突（gpo 探针看策略来源）。

## 6. 证据习惯

- 保存"不通时刻"的 ipconfig /all + route print + nslookup 结果；变更对齐（网卡驱动更新/VPN 装卸/准入客户端升级）。
