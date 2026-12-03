/**
 * 桌面能力的统一入口：在 Wails 窗口中调用 Go 端绑定与 Wails 运行时，在浏览器开发模式下
 * 回退到浏览器能力。
 *
 * macOS 的 WKWebView 不显示 `window.confirm`，`navigator.clipboard` 在 `wails://` 页面中
 * 也不可靠，因此确认框与剪贴板在桌面窗口中一律走 Go 端与 Wails 运行时。
 */
import type { DesktopApp } from '@/types/wails'

/** 返回 Go 端绑定；浏览器开发模式下为 undefined。 */
export function desktopApp(): DesktopApp | undefined {
  return window.go?.main?.App
}

/** 是否运行在桌面窗口中（可以使用系统对话框）。 */
export function isDesktop(): boolean {
  return Boolean(desktopApp())
}

/** 返回 HTTP API 的访问令牌：桌面窗口由 Go 端提供，开发模式取 VITE_GXX_IDE_TOKEN。 */
export async function apiToken(): Promise<string | undefined> {
  const app = desktopApp()
  return app ? app.Token() : import.meta.env.VITE_GXX_IDE_TOKEN
}

/** 用系统对话框选择规则文件；取消时返回空串，浏览器开发模式下返回 null。 */
export async function pickRuleFile(defaultDir = ''): Promise<string | null> {
  const app = desktopApp()
  return app ? app.OpenRuleFile(defaultDir) : null
}

/** 用系统对话框选择指纹目录；取消时返回空串，浏览器开发模式下返回 null。 */
export async function pickRuleDirectory(defaultDir = ''): Promise<string | null> {
  const app = desktopApp()
  return app ? app.OpenRuleDirectory(defaultDir) : null
}

/** 用系统对话框选择保存位置；取消时返回空串，浏览器开发模式下返回 null。 */
export async function pickSavePath(defaultDir: string, defaultName: string): Promise<string | null> {
  const app = desktopApp()
  return app ? app.SaveRuleFile(defaultDir, defaultName) : null
}

/** 请用户确认操作。 */
export async function confirmAction(title: string, message: string): Promise<boolean> {
  const app = desktopApp()
  return app ? app.Confirm(title, message) : window.confirm(`${title}\n\n${message}`)
}

/** 打开 Swagger API 文档：桌面窗口用系统浏览器打开本机端口，开发模式在新标签页打开。 */
export function openAPIDocs(): void {
  const app = desktopApp()
  if (app) void app.OpenAPIDocs()
  else window.open('/swagger/index.html', '_blank', 'noopener')
}

/** 在系统浏览器中打开外部链接；开发模式在新标签页打开。 */
export function openExternal(url: string): void {
  if (window.runtime?.BrowserOpenURL) window.runtime.BrowserOpenURL(url)
  else window.open(url, '_blank', 'noopener')
}

/** 把文本写入剪贴板，失败时抛出错误。 */
export async function copyText(text: string): Promise<void> {
  if (window.runtime?.ClipboardSetText) {
    if (await window.runtime.ClipboardSetText(text)) return
    throw new Error('写入剪贴板失败')
  }
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return
    } catch {
      // 非安全上下文或没有用户激活时回退到 execCommand。
    }
  }
  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.setAttribute('readonly', '')
  textarea.style.position = 'fixed'
  textarea.style.opacity = '0'
  document.body.appendChild(textarea)
  textarea.select()
  const copied = document.execCommand('copy')
  textarea.remove()
  if (!copied) throw new Error('写入剪贴板失败')
}

/** 读取剪贴板中的文本。 */
export async function readClipboardText(): Promise<string> {
  if (window.runtime?.ClipboardGetText) return window.runtime.ClipboardGetText()
  if (navigator.clipboard?.readText) return navigator.clipboard.readText()
  throw new Error('当前环境不支持读取剪贴板，请在编辑器中直接粘贴')
}

/** 读取用户在文件选择框中选择的文本文件。 */
export function readLocalFile(file: File): Promise<string> {
  if (file.size > 4 << 20) return Promise.reject(new Error('YAML 文件超过 4 MiB 上限'))
  return file.text()
}
