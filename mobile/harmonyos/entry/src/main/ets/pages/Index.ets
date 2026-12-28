import { NodeBridge, type MobileNodeStatusPayload } from '../bridge/NodeBridge';

@Entry
@Component
struct Index {
  @State tunnelEnabled: boolean = false;
  @State statusText: string = 'Mnesic Local Bank Active (Offline)';

  aboutToAppear(): void {
    NodeBridge.getInstance().onStatus((st: MobileNodeStatusPayload) => {
      this.tunnelEnabled = st.tunnelEnabled;
      this.statusText = st.notificationTitle;
    });
  }

  build() {
    Column({ space: 16 }) {
      Text('Mnesic Equal-Citizen Node')
        .fontSize(22)
        .fontWeight(FontWeight.Bold)
      Text(this.statusText)
        .fontSize(15)
      Button(this.tunnelEnabled ? 'Stop Reverse MCP Tunnel' : 'Start Reverse MCP Tunnel')
        .onClick(() => {
          NodeBridge.getInstance().toggleTunnel(!this.tunnelEnabled);
        })
    }
    .width('100%')
    .height('100%')
    .justifyContent(FlexAlign.Center)
    .padding(24)
  }
}
