import { getJSON, postJSON, deleteJSON, type RequestOptions } from './client'
import type { LibraryCatalog, LoadYAMLOutput, OpenLibraryInput, PathOutput, SaveYAMLInput } from '@/types/api'

/** 默认指纹库目录（与主项目 fingerYaml/ 对齐）。 */
export function defaultLibraryDir(options?: RequestOptions) {
  return getJSON<PathOutput>('/api/v1/library/default', undefined, options)
}

/** 登记指纹目录并返回绝对路径（不读取规则）；rootDir 为空时为默认目录。 */
export function openLibraryRoot(rootDir: string, options?: RequestOptions) {
  return postJSON<OpenLibraryInput, PathOutput>('/api/v1/library/open', { rootDir }, options)
}

/** 列出指纹目录下的全部规则：每个文件的规则元数据、诊断，以及跨文件的问题。 */
export function listLibrary(rootDir: string, options?: RequestOptions) {
  return getJSON<LibraryCatalog>('/api/v1/library/list', { rootDir }, options)
}

/** 读取指纹文件；文件须位于已选择的目录内。 */
export function loadYAML(path: string, options?: RequestOptions) {
  return getJSON<LoadYAMLOutput>('/api/v1/library/load', { path }, options)
}

/**
 * 保存指纹文件；引擎无法加载的内容不会写入。createOnly 为 true 时只创建新文件，同名文件已存在时
 * 返回 409（见 isConflictError），不覆盖。
 */
export function saveYAML(path: string, content: string, createOnly = false, options?: RequestOptions) {
  return postJSON<SaveYAMLInput, PathOutput>('/api/v1/library/save', { path, content, createOnly }, options)
}

/** 删除指纹文件。 */
export function deleteYAML(path: string, options?: RequestOptions) {
  return deleteJSON<PathOutput>('/api/v1/library/delete', { path }, options)
}
