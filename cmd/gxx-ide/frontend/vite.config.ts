import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { fileURLToPath, URL } from 'node:url'

// Wails v2 默认把前端构建产物输出到 frontend/dist，并由 Go 端 //go:embed all:frontend/dist 嵌入。
// 开发模式下通过 Vite 代理把 /api 与 /swagger 转发到本地 Gin server（默认 :9527），
// 让前端开发体验与 production 环境完全一致。
// 端口与 ide-dev.sh 的 GXX_IDE_API_PORT 保持一致。
const apiPort = process.env.GXX_IDE_API_PORT || '9527'
const apiTarget = `http://127.0.0.1:${apiPort}`

export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2020',
    // Vite 8 由 Rolldown 打包：Monaco 体积最大，单独成块以便与业务代码分开缓存。
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            // 分组会连带收入被捕获模块的依赖。Vite 的预加载函数与 oxc 的语法辅助函数（如 defineProperty）
            // 业务代码和 Monaco 都在用，若归入 monaco 块，入口与各页面会为它们提前加载整个 Monaco；
            // 先把它们单独成块（优先级更高）。
            { name: 'runtime-helpers', test: /vite[\\/]preload-helper|@oxc-project[\\/+]runtime/, priority: 2 },
            { name: 'monaco', test: /node_modules[\\/]monaco-editor[\\/]/, priority: 1 },
          ],
        },
      },
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true,
      },
      '/swagger': {
        target: apiTarget,
        changeOrigin: true,
      },
      '/healthz': {
        target: apiTarget,
        changeOrigin: true,
      },
    },
  },
})
