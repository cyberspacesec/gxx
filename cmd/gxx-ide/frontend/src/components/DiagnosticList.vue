<script setup lang="ts">
/**
 * 校验诊断列表：错误（使规则无法加载或求值）在前，标准格式提示在后。
 * 带行号的条目可以点击，父组件据此跳转到对应位置。
 */
import type { Diagnostic } from '@/types/api'
import { describeDiagnostic } from '@/utils/diagnostics'

defineProps<{ errors: Diagnostic[]; warnings: Diagnostic[] }>()
const emit = defineEmits<{ (e: 'locate', d: Diagnostic): void }>()
</script>

<template>
  <ul class="diag-list">
    <li
      v-for="(d, i) in [...errors.map((x) => ({ ...x, level: 'err' })), ...warnings.map((x) => ({ ...x, level: 'warn' }))]"
      :key="i"
      class="diag-item"
      :class="[d.level, { clickable: d.line > 0 }]"
      @click="d.line > 0 && emit('locate', d)"
    >
      <span class="badge">{{ d.level === 'err' ? '错误' : '格式' }}</span>
      <span v-if="d.line" class="pos">{{ d.line }}:{{ d.column || 1 }}</span>
      <code v-if="d.field" class="field">{{ d.field }}</code>
      <span class="msg">{{ describeDiagnostic(d) }}</span>
    </li>
  </ul>
</template>

<style scoped>
.diag-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.diag-item {
  display: flex;
  align-items: baseline;
  gap: 8px;
  padding: 5px 8px;
  border-radius: var(--radius-sm);
  font-size: 12px;
  line-height: 1.5;
  background: var(--color-warning-bg);
}
.diag-item.err {
  background: var(--color-error-bg);
}
.diag-item.clickable {
  cursor: pointer;
}
.diag-item.clickable:hover {
  outline: 1px solid var(--color-border);
}
.badge {
  flex-shrink: 0;
  font-size: 11px;
  font-weight: 600;
  color: var(--color-warning);
}
.err .badge {
  color: var(--color-error);
}
.pos {
  flex-shrink: 0;
  font-family: var(--font-mono);
  color: var(--color-text-muted);
}
.field {
  flex-shrink: 0;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--color-text-secondary);
}
.msg {
  color: var(--color-text);
  word-break: break-word;
  white-space: pre-wrap;
}
</style>
