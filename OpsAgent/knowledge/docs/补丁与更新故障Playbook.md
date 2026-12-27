# 补丁与更新故障 排查 Playbook

## 更新失败/反复装同一个补丁

1. updates 探针：最近补丁清单、失败记录、待重启标记。
2. Windows Update 事件（Microsoft-Windows-WindowsUpdateClient，级别≤3）看失败码：
   - 0x80070002/0x8007000d：组件存储损坏 → DISM /Online /Cleanup-Image /RestoreHealth + sfc /scannow（**写操作，AI 只给命令让人工执行**）。
   - 0x800f0922：空间不足/域控连通问题；0x8024402c：代理挡了 WSUS。
   - 同一个 KB 反复"成功"：实际没装上，看 19 号 MsiInstaller 事件与 DISM /Online /Get-Packages 核实。
3. "待重启"长期挂着：重启管理器被策略延迟（gpo 探针）；员工长期不关机（upptime）。
4. WSUS 环境：客户端指向内网 WSUS（注册表 WUServer），失败先看与 WSUS 服务器连通性——公网直连思路在此无效。

## 装了补丁后出问题

- **变更对齐**：updates 清单时间 vs 故障首发时间，2~3 天内的 KB 是头号嫌疑。
- 回滚路径：卸载 KB（wusa /uninstall，写操作人工执行）或系统还原点；企业批量出问题优先查 WSUS 推送批次。
- 驱动经 Windows Update 被替换：NVIDIA/Realtek 驱动被新版替换后蓝屏/异常——设备管理器回退或锁定驱动更新策略（报备）。

## .NET / 运行库类

- 应用启动报 .NET 错误：事件 1000 的 Faulting module=clr.dll/mscoree → .NET 版本问题；装了"某程序需要 .NET 3.5"失败：0x800F0906 需要源文件或 WSUS 配置。

## Office/第三方更新器

- Office 即点即用更新失败（事件 300+ OOffice）：C2R 服务损坏，人工修复命令给到。
- 第三方"更新器"常驻（flash helper 之类）：多半是垃圾，处理前确认非管控组件。
