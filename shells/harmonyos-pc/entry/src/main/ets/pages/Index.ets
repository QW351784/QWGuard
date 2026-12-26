import qwOhos from 'libqw_ohos.so';
import { common } from '@kit.AbilityKit';

@Entry
@Component
struct Index {
  @State bridgeVersion: string = qwOhos.bridgeVersion();
  @State result: string = '';
  @State pathInput: string = '';
  @State hostInput: string = '127.0.0.1';
  @State quarantineId: string = '';
  @State startupId: string = '';
  @State pidInput: string = '';
  @State stateDir: string = '';

  aboutToAppear(): void {
    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      const dir = ctx.filesDir + '/qwguard';
      const reply: string = qwOhos.invoke('set_state_dir', `{"path":${JSON.stringify(dir)}}`);
      if (reply.includes('"success":true')) {
        this.stateDir = dir;
      }
    } catch (err) {
      this.stateDir = '';
    }
    this.runAction('platform_capabilities', '');
  }

  runAction(action: string, request: string): void {
    try {
      this.result = request.length > 0
        ? qwOhos.invoke(action, request)
        : qwOhos.invoke(action);
    } catch (err) {
      this.result = '{"success":false,"code":-1,"message":"NAPI call failed"}';
    }
  }

  confirmAction(title: string, message: string, action: string, request: string): void {
    AlertDialog.show({
      title: title,
      message: message,
      autoCancel: true,
      primaryButton: {
        value: '取消',
        action: () => {}
      },
      secondaryButton: {
        value: '确认',
        fontColor: '#B3261E',
        action: () => {
          this.runAction(action, request);
        }
      }
    });
  }

  pathJson(): string {
    return JSON.stringify(this.pathInput);
  }

  requirePath(): boolean {
    if (!this.pathInput.startsWith('/')) {
      this.result = '{"success":false,"code":-1,"message":"请先填写以 / 开头的绝对路径"}';
      return false;
    }
    return true;
  }

  runPathScan(mode: string): void {
    if (!this.requirePath()) {
      return;
    }
    this.runAction('cleanup_scan_mode', `{"mode":"${mode}","path":${this.pathJson()}}`);
  }

  runFileTool(action: string, engine: string): void {
    if (!this.requirePath()) {
      return;
    }
    this.runAction(action, `{"path":${this.pathJson()},"engine":"${engine}"}`);
  }

  runShredder(dryRun: boolean): void {
    if (!this.requirePath()) {
      return;
    }
    const paths = JSON.stringify([this.pathInput]);
    if (dryRun) {
      this.runAction('shredder_run', `{"paths":${paths},"passes":3,"dry_run":true}`);
      return;
    }
    this.confirmAction(
      '确认粉碎文件',
      '将多遍覆写该路径且不可恢复，确认继续？',
      'shredder_run',
      `{"paths":${paths},"passes":3,"dry_run":false,"confirm_shred":true}`
    );
  }

  runQuarantine(action: string, label: string): void {
    const id = this.quarantineId.trim();
    if (id.length === 0) {
      this.result = '{"success":false,"code":-1,"message":"请先填写隔离项 id"}';
      return;
    }
    const request: string = `{"id":${JSON.stringify(id)}}`;
    this.confirmAction(label, `隔离项 ${id}，确认执行？`, action, request);
  }

  runStartupToggle(enable: boolean): void {
    const id = this.startupId.trim();
    if (id.length === 0) {
      this.result = '{"success":false,"code":-1,"message":"请先填写启动项 id"}';
      return;
    }
    const request: string = `{"id":${JSON.stringify(id)},"enable":${enable ? 'true' : 'false'}}`;
    const label = enable ? '启用启动项' : '禁用启动项';
    this.confirmAction(label, `启动项 ${id}，确认执行？`, 'persistence_toggle', request);
  }

  runKillProcess(): void {
    const pid = Number(this.pidInput.trim());
    if (!Number.isInteger(pid) || pid <= 0) {
      this.result = '{"success":false,"code":-1,"message":"请填写正整数 PID"}';
      return;
    }
    const request: string = `{"pid":${pid},"force":true}`;
    this.confirmAction('结束进程', `将结束进程 ${pid}，确认继续？`, 'process_kill', request);
  }

  @Builder
  SectionTitle(label: string) {
    Text(label)
      .width('92%')
      .fontSize(17)
      .fontWeight(FontWeight.Bold)
      .margin({ top: 16, bottom: 4 })
      .textAlign(TextAlign.Start)
  }

  @Builder
  ActionButton(label: string, action: string, request: string) {
    Button(label)
      .width('92%')
      .height(38)
      .margin({ top: 6 })
      .onClick(() => this.runAction(action, request))
  }

  @Builder
  ConfirmButton(label: string, action: string, request: string, message: string) {
    Button(label)
      .width('92%')
      .height(38)
      .margin({ top: 6 })
      .backgroundColor('#B3261E')
      .onClick(() => this.confirmAction(label, message, action, request))
  }

  build() {
    Column({ space: 6 }) {
      Text('QWGuard')
        .fontSize(26)
        .fontWeight(FontWeight.Bold)
        .margin({ top: 16 })
      Text(`HarmonyOS PC · ${this.bridgeVersion}`)
        .fontSize(12)
        .fontColor('#666666')
      Text(this.stateDir.length > 0 ? `状态目录：${this.stateDir}` : '状态目录：未初始化')
        .fontSize(11)
        .fontColor('#666666')

      Scroll() {
        Column() {
          this.SectionTitle('路径与主机')
          TextInput({ placeholder: '绝对路径（磁盘 / 清理 / 查杀 / 粉碎）', text: this.pathInput })
            .width('92%')
            .height(38)
            .onChange((value: string) => { this.pathInput = value; })
          TextInput({ placeholder: '网络诊断主机', text: this.hostInput })
            .width('92%')
            .height(38)
            .margin({ top: 6 })
            .onChange((value: string) => { this.hostInput = value; })
          Button('网络诊断（443 端口）')
            .width('92%')
            .height(38)
            .margin({ top: 6 })
            .onClick(() => {
              this.runAction('network_diagnose',
                `{"host":${JSON.stringify(this.hostInput)},"port":443,"local_port":0}`);
            })
          Button('磁盘分析')
            .width('92%')
            .height(38)
            .margin({ top: 6 })
            .onClick(() => {
              if (this.pathInput.length === 0) {
                this.runAction('disk_analyze', '{}');
              } else if (this.requirePath()) {
                this.runAction('disk_analyze', `{"path":${this.pathJson()}}`);
              }
            })

          this.SectionTitle('安全体检')
          this.ActionButton('安全体检（系统防护）', 'security_posture', '')
          this.ActionButton('防御模型体检', 'defense_audit', '')
          this.ActionButton('漏洞扫描', 'vuln_scan', '')
          this.ActionButton('系统版本', 'os_version', '')
          this.ActionButton('规则库状态', 'rules_status', '')
          this.ActionButton('平台能力矩阵', 'platform_capabilities', '')

          this.SectionTitle('清理与撤销')
          this.ActionButton('快速清理扫描', 'cleanup_scan', '')
          this.ActionButton('清理扫描进度', 'cleanup_progress', '')
          Button('大文件扫描（当前路径）')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => this.runPathScan('bigfiles'))
          Button('重复文件扫描（当前路径）')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => this.runPathScan('duplicates'))
          Button('项目缓存扫描（当前路径）')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => this.runPathScan('projects'))
          this.ConfirmButton(
            '清理安全项（移入回收站）',
            'cleanup_execute_safe',
            '',
            '仅清理扫描结果中默认勾选的安全缓存，移入回收站并可撤销。确认继续？'
          )
          this.ActionButton('撤销上次清理', 'undo_last_cleanup', '')

          this.SectionTitle('文档防勒索与隔离库')
          this.ConfirmButton(
            '文档防勒索备份',
            'doc_backup',
            '',
            '将桌面/文档/图片中的办公文档快照备份到应用状态目录。确认继续？'
          )
          this.ConfirmButton(
            '文档快照恢复',
            'doc_restore',
            '',
            '将最新一次文档备份还原到原路径，不覆盖已有文件。确认继续？'
          )
          this.ActionButton('隔离库列表', 'quarantine_list', '')
          Button('隔离当前路径文件')
            .width('92%').height(38).margin({ top: 6 }).backgroundColor('#B3261E')
            .onClick(() => {
              if (this.requirePath()) {
                const request: string = `{"path":${this.pathJson()},"engine":"user","reason":"ArkUI 手动隔离"}`;
                this.confirmAction(
                  '隔离文件',
                  '文件将移入隔离库，不能直接运行；确认继续？',
                  'quarantine_add',
                  request
                );
              }
            })
          TextInput({ placeholder: '隔离项 id', text: this.quarantineId })
            .width('92%').height(38).margin({ top: 6 })
            .onChange((value: string) => { this.quarantineId = value; })
          Button('恢复隔离项')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => this.runQuarantine('quarantine_restore', '恢复隔离项'))
          Button('彻底删除隔离项')
            .width('92%').height(38).margin({ top: 6 }).backgroundColor('#B3261E')
            .onClick(() => this.runQuarantine('quarantine_delete', '彻底删除隔离项'))
          this.ConfirmButton(
            '清空隔离库',
            'quarantine_clear',
            '',
            '将彻底删除隔离库中的全部文件，不可恢复。确认继续？'
          )

          this.SectionTitle('文件查杀与粉碎')
          Button('AI 文件证据搜索')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => {
              if (this.requirePath()) {
                this.runAction('ai_search', `{"path":${this.pathJson()}}`);
              }
            })
          Button('启发式查杀')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => this.runFileTool('scan_file', 'heuristic'))
          Button('特征规则查杀')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => this.runFileTool('scan_file', 'signature'))
          Button('YARA 本地查杀')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => this.runFileTool('scan_file', 'yara'))
          Button('文件粉碎预演')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => this.runShredder(true))
          Button('粉碎文件（不可恢复）')
            .width('92%').height(38).margin({ top: 6 }).backgroundColor('#B3261E')
            .onClick(() => this.runShredder(false))

          this.SectionTitle('外设与网络')
          this.ActionButton('U 盘 autorun 扫描', 'usb_guard_scan', '')
          this.ConfirmButton(
            '清理 U 盘 autorun.inf',
            'usb_guard_clean',
            '',
            '清理前会自动备份 autorun.inf 内容。确认继续？'
          )
          this.ActionButton('U 盘快速查杀', 'usb_autoscan', '')
          this.ActionButton('网络连接详情', 'network_connections', '')
          this.ActionButton('GPU 能力探测', 'gpu_capabilities', '')

          this.SectionTitle('启动项、进程与硬件')
          this.ActionButton('启动项扫描', 'persistence_scan', '')
          TextInput({ placeholder: '启动项 id', text: this.startupId })
            .width('92%').height(38).margin({ top: 6 })
            .onChange((value: string) => { this.startupId = value; })
          Button('启用启动项')
            .width('92%').height(38).margin({ top: 6 })
            .onClick(() => this.runStartupToggle(true))
          Button('禁用启动项')
            .width('92%').height(38).margin({ top: 6 }).backgroundColor('#B3261E')
            .onClick(() => this.runStartupToggle(false))
          this.ActionButton('进程列表', 'process_list', '{"limit":20}')
          TextInput({ placeholder: '进程 PID', text: this.pidInput })
            .width('92%').height(38).margin({ top: 6 })
            .onChange((value: string) => { this.pidInput = value; })
          Button('结束进程')
            .width('92%').height(38).margin({ top: 6 }).backgroundColor('#B3261E')
            .onClick(() => this.runKillProcess())
          this.ActionButton('硬件信息', 'hardware_info', '')
          this.ActionButton('硬件指标', 'hardware_metrics', '')
        }
        .width('100%')
        .padding({ bottom: 16 })
      }
      .layoutWeight(1)
      .width('100%')

      Scroll() {
        Text(this.result.length > 0 ? this.result : 'No result yet')
          .fontSize(12)
          .fontFamily('monospace')
          .width('100%')
          .copyOption(CopyOptions.LocalDevice)
      }
      .width('92%')
      .height('28%')
      .padding(10)
      .backgroundColor('#F5F5F5')
      .borderRadius(8)
    }
    .width('100%')
    .height('100%')
    .padding({ bottom: 12 })
  }
}