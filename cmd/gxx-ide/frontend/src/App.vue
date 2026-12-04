<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { health } from '@/api'
import ToastHost from '@/components/ToastHost.vue'
import { isDark, toggleTheme } from '@/composables/useTheme'
import { openAPIDocs } from '@/utils/desktop'

const route = useRoute()
const router = useRouter()

const tabs = computed(() =>
  router.options.routes
    .filter((r) => r.name)
    .map((r) => ({
      name: r.name as string,
      path: r.path,
      title: (r.meta as Record<string, string>)?.title || r.path,
    })),
)

/** 后端程序的版本，即当前运行的 GXX IDE 版本；读取失败时不显示。 */
const appVersion = ref('')
onMounted(async () => {
  try {
    appVersion.value = (await health()).version ?? ''
  } catch {
    appVersion.value = ''
  }
})
</script>

<template>
  <div class="app-shell">
    <header class="app-header panel">
      <div class="brand">
        <span class="brand-name">GXX 指纹规则编辑器</span>
        <span v-if="appVersion" class="brand-version" :title="`当前运行版本 ${appVersion}`">v{{ appVersion }}</span>
      </div>
      <nav class="nav-tabs">
        <button
          v-for="tab in tabs"
          :key="tab.name"
          class="nav-tab"
          :class="{ active: route.name === tab.name }"
          @click="router.push(tab.path)"
        >
          {{ tab.title }}
        </button>
      </nav>
      <button class="theme-toggle" :title="isDark ? '切换到亮色' : '切换到暗色'" @click="toggleTheme">
        {{ isDark ? '☀️' : '🌙' }}
      </button>
      <!-- 桌面窗口用系统浏览器打开本机端口的 Swagger；开发模式经 vite 代理在新标签页打开。 -->
      <button type="button" class="swagger-link" @click="openAPIDocs">API 文档</button>
    </header>
    <main class="app-main">
      <!-- 三个视图在切换时保留状态（未保存的规则、请求表单、选中的文件），不因切换而丢失。 -->
      <router-view v-slot="{ Component }">
        <keep-alive>
          <component :is="Component" />
        </keep-alive>
      </router-view>
    </main>
    <ToastHost />
  </div>
</template>

<style scoped>
.app-shell {
  display: flex;
  flex-direction: column;
  height: 100vh;
  overflow: hidden;
  background: var(--color-bg);
}
.app-header {
  display: flex;
  align-items: center;
  gap: 24px;
  padding: 0 20px;
  height: 52px;
  flex-shrink: 0;
  border-radius: 0;
  border-top: none;
  border-left: none;
  border-right: none;
  background: var(--color-surface);
  border-bottom: 1px solid var(--color-border-light);
  box-shadow: var(--shadow-sm);
}
.brand {
  display: flex;
  flex-direction: column;
  gap: 2px;
  white-space: nowrap;
}
.brand-name {
  font-size: 15px;
  font-weight: 700;
  line-height: 1.2;
  color: var(--color-text);
  letter-spacing: -0.01em;
}
.brand-version {
  font-size: 11px;
  line-height: 1.2;
  color: var(--color-text-muted);
  font-variant-numeric: tabular-nums;
}
.nav-tabs {
  display: flex;
  gap: 4px;
  flex: 1;
}
.nav-tab {
  padding: 6px 16px;
  border: none;
  background: transparent;
  color: var(--color-text-secondary);
  cursor: pointer;
  border-radius: var(--radius-sm);
  font-size: 13px;
}
.nav-tab:hover {
  color: var(--color-primary);
  background: var(--color-primary-soft);
}
.nav-tab.active {
  color: var(--color-primary);
  background: var(--color-primary-soft);
  font-weight: 600;
}
.theme-toggle {
  background: transparent;
  border: 1px solid var(--color-border);
  border-radius: var(--radius-sm);
  padding: 4px 10px;
  cursor: pointer;
  font-size: 14px;
  color: var(--color-text-secondary);
  transition: all 0.15s;
  line-height: 1;
}
.theme-toggle:hover {
  border-color: var(--color-primary);
  color: var(--color-primary);
  background: var(--color-primary-soft);
}
.swagger-link {
  border: none;
  background: none;
  padding: 0;
  cursor: pointer;
  color: var(--color-text-muted);
  font-size: 12px;
  white-space: nowrap;
}
.swagger-link:hover {
  color: var(--color-primary);
}
.app-main {
  flex: 1;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}
</style>
