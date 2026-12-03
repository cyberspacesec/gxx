/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** 浏览器开发模式下访问 HTTP API 的令牌，由 ide-dev.sh 与后端共用同一个值。 */
  readonly VITE_GXX_IDE_TOKEN?: string
}

declare module '*.vue' {
  import type { DefineComponent } from 'vue'
  const component: DefineComponent<object, object, unknown>
  export default component
}
