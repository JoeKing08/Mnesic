import UIAbility from '@ohos.app.ability.UIAbility';
import type window from '@ohos.window';
import { NodeBridge } from '../bridge/NodeBridge';

export default class EntryAbility extends UIAbility {
  onCreate(): void {
    NodeBridge.getInstance().ensureStarted(this.context);
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    windowStage.loadContent('pages/Index');
  }

  onBackground(): void {
    NodeBridge.getInstance().onLifecyclePause();
  }

  onForeground(): void {
    NodeBridge.getInstance().onLifecycleResume();
  }
}
