import qwOhos from 'libqw_ohos.so';

@Entry
@Component
struct Index {
  @State bridgeVersion: string = qwOhos.bridgeVersion();
  @State result: string = '';

  aboutToAppear(): void {
    this.runAction('platform_capabilities', '');
  }

  runAction(action: string, request: string): void {
    try {
      this.result = request.length > 0
        ? qwOhos.invoke(action, request)
        : qwOhos.invoke(action);
    } catch (err) {
      this.result = JSON.stringify({
        success: false,
        code: -1,
        message: 'NAPI call failed'
      });
    }
  }

  @Builder
  ActionButton(label: string, action: string, request: string) {
    Button(label)
      .width('92%')
      .margin({ top: 8 })
      .onClick(() => this.runAction(action, request))
  }

  build() {
    Column({ space: 8 }) {
      Text('QWGuard')
        .fontSize(28)
        .fontWeight(FontWeight.Bold)
      Text(`HarmonyOS PC shell · bridge ${this.bridgeVersion}`)
        .fontSize(13)
        .fontColor('#666666')
      this.ActionButton('Platform capabilities', 'platform_capabilities', '')
      this.ActionButton('Hardware info', 'hardware_info', '')
      this.ActionButton('Hardware metrics', 'hardware_metrics', '')
      this.ActionButton('Process list', 'process_list', '{"limit":20}')
      this.ActionButton('Startup scan', 'persistence_scan', '')
      this.ActionButton('Network connections', 'network_connections', '')
      this.ActionButton('Disk analyze (home)', 'disk_analyze', '{}')
      Scroll() {
        Text(this.result.length > 0 ? this.result : 'No result yet')
          .fontSize(12)
          .fontFamily('monospace')
          .width('100%')
          .copyOption(CopyOptions.LocalDevice)
      }
      .layoutWeight(1)
      .width('92%')
      .padding(10)
      .backgroundColor('#F5F5F5')
      .borderRadius(8)
    }
    .width('100%')
    .height('100%')
    .padding({ top: 24, bottom: 16 })
  }
}