import { readonly, ref } from 'vue'

export type ToastLevel = 'ok' | 'warn' | 'err'

export interface Toast {
  id: number
  level: ToastLevel
  text: string
}

const toasts = ref<Toast[]>([])
let nextId = 0

/**
 * 全局轻提示：复制、导入、保存等操作的结果。由 App.vue 中的 ToastHost 统一显示，
 * 默认 3 秒后消失，错误提示停留 6 秒。
 */
export function useToast() {
  function show(text: string, level: ToastLevel = 'ok') {
    const id = ++nextId
    toasts.value.push({ id, level, text })
    setTimeout(() => dismiss(id), level === 'err' ? 6000 : 3000)
  }
  function dismiss(id: number) {
    toasts.value = toasts.value.filter((t) => t.id !== id)
  }
  return { toasts: readonly(toasts), show, dismiss }
}
