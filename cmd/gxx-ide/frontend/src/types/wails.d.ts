/**
 * Wails 桌面窗口注入的全局对象。
 *
 * - `window.go.main.App`：Go 端 `App`（cmd/gxx-ide/app.go）绑定的方法，返回 Promise；
 * - `window.runtime`：Wails 运行时（剪贴板、系统浏览器等）。
 *
 * 浏览器开发模式下两者都不存在，调用方经 `@/utils/desktop` 判断并回退到浏览器能力。
 * 这里只声明用到的方法；`wails build` 生成的 wailsjs/ 目录不进入版本控制，前端不依赖它。
 */
export interface DesktopApp {
  Token(): Promise<string>
  OpenRuleFile(defaultDir: string): Promise<string>
  OpenRuleDirectory(defaultDir: string): Promise<string>
  SaveRuleFile(defaultDir: string, defaultName: string): Promise<string>
  Confirm(title: string, message: string): Promise<boolean>
  OpenAPIDocs(): Promise<void>
}

export interface WailsRuntime {
  ClipboardGetText(): Promise<string>
  ClipboardSetText(text: string): Promise<boolean>
  BrowserOpenURL(url: string): void
}

declare global {
  interface Window {
    go?: { main?: { App?: DesktopApp } }
    runtime?: WailsRuntime
  }
}
