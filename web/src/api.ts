export const API = '';

let token: string = localStorage.getItem('token') || '';

export function setToken(t: string) {
  token = t;
  localStorage.setItem('token', t);
}

export function getToken() {
  return token;
}

// 角色：admin=管理员（全部权限）/ operator=操作员（除系统设置外可操作）/
// auditor=审计员（除系统设置外只读）/ viewer=历史默认只读角色
export function getRole(): string {
  return localStorage.getItem('role') || 'viewer';
}

export function setRole(r: string) {
  localStorage.setItem('role', r);
}

// canWrite 是否可执行写操作（创建/修改/删除/AI 研判等）：审计员与只读 viewer 不可
export function canWrite(): boolean {
  return ['admin', 'operator'].includes(getRole());
}

export function isAdmin(): boolean {
  return getRole() === 'admin';
}

export async function request(path: string, opts: RequestInit = {}): Promise<any> {
  const res = await fetch(API + path, {
    ...opts,
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
      ...(opts.headers || {}),
    },
  });
  if (res.status === 401) {
    const body = await res.json().catch(() => ({}));
    localStorage.removeItem('token');
    // 登录页本身的 401（密码错误等）只报错不跳转——否则整页 reload 会把错误提示冲掉
    const h = window.location.hash || '';
    if (!h.startsWith('#login') && !h.startsWith('#/login')) {
      window.location.hash = '#login';
      window.location.reload();
    }
    throw new Error(body.error || '未登录或登录已过期');
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `HTTP ${res.status}`);
  }
  return res.json();
}

export const api = {
  login: (username: string, password: string) =>
    request('/api/login', { method: 'POST', body: JSON.stringify({ username, password }) }),
  me: () => request('/api/auth/me'),
  users: () => request('/api/users'),
  createUser: (username: string, password: string, role: string) =>
    request('/api/users', { method: 'POST', body: JSON.stringify({ username, password, role }) }),
  setUserRole: (username: string, role: string) =>
    request(`/api/users/${encodeURIComponent(username)}/role`, { method: 'PUT', body: JSON.stringify({ role }) }),
  resetUserPassword: (username: string, password: string) =>
    request(`/api/users/${encodeURIComponent(username)}/password`, { method: 'PUT', body: JSON.stringify({ password }) }),
  deleteUser: (username: string) =>
    request(`/api/users/${encodeURIComponent(username)}`, { method: 'DELETE' }),
  changePassword: (oldPassword: string, newPassword: string) =>
    request('/api/auth/password', { method: 'POST', body: JSON.stringify({ old_password: oldPassword, new_password: newPassword }) }),
  projects: () => request('/api/projects'),
  deleteProject: (id: number) => request(`/api/projects/${id}`, { method: 'DELETE' }),
  createProject: (name: string, description: string) =>
    request('/api/projects', { method: 'POST', body: JSON.stringify({ name, description }) }),
  stats: (pid: number) => request(`/api/stats?project_id=${pid}`),
  listAssets: (pid: number, type: string, q = '', limit = 100, offset = 0) =>
    request(`/api/assets?project_id=${pid}&type=${type}&q=${encodeURIComponent(q)}&limit=${limit}&offset=${offset}`),
  ipDetail: (pid: number, ip: string) => request(`/api/assets/ip/${ip}?project_id=${pid}`),
  getFPAssets: (pid: number) => request(`/api/fp-assets?project_id=${pid}`),
  setFPAssets: (pid: number, items: string[]) => request(`/api/fp-assets?project_id=${pid}`, { method: 'PUT', body: JSON.stringify({ items }) }),
  getFPServers: (pid: number) => request(`/api/fp-servers?project_id=${pid}`),
  setFPServers: (pid: number, items: string[]) => request(`/api/fp-servers?project_id=${pid}`, { method: 'PUT', body: JSON.stringify({ items }) }),
  getFPTechs: (pid: number) => request(`/api/fp-techs?project_id=${pid}`),
  setFPTechs: (pid: number, items: string[]) => request(`/api/fp-techs?project_id=${pid}`, { method: 'PUT', body: JSON.stringify({ items }) }),
  getScopeAssets: (pid: number) => request(`/api/scope-assets?project_id=${pid}`),
  // 全部清空：清空全部类型资产且不进入拉黑列表（下次扫描重新采集）
  purgeAssets: (pid: number) =>
    request(`/api/assets/all?project_id=${pid}&purge=1`, { method: 'DELETE' }),
  setScopeAssets: (pid: number, items: string[]) => request(`/api/scope-assets?project_id=${pid}`, { method: 'PUT', body: JSON.stringify({ items }) }),
  vulnDetail: (id: number) => request(`/api/vulnerabilities/${id}`),
  getAIConfig: () => request('/api/system/ai'),
  getRuntime: () => request('/api/system/runtime'),
  setRuntime: (l: any) => request('/api/system/runtime', { method: 'PUT', body: JSON.stringify(l) }),
  setAIConfig: (cfg: any) => request('/api/system/ai', { method: 'PUT', body: JSON.stringify(cfg) }),
  aiModels: (baseUrl?: string, apiKey?: string) =>
    request('/api/system/ai/models', { method: 'POST', body: JSON.stringify({ base_url: baseUrl || '', api_key: apiKey || '' }) }),
  aiAnalyzeAll: (pid: number) => request(`/api/vulnerabilities/ai-analyze-all?project_id=${pid}`, { method: 'POST' }),
  aiAnalyze: (id: number) => request(`/api/vulnerabilities/${id}/ai-analyze`, { method: 'POST' }),
  vulnsClear: (pid: number) => request(`/api/vulnerabilities?project_id=${pid}`, { method: 'DELETE' }),
  vulnDelete: (id: number) => request(`/api/vulnerabilities/${id}`, { method: 'DELETE' }),
  vulnMark: (id: number, mark: string) =>
    request(`/api/vulnerabilities/${id}/mark`, { method: 'PUT', body: JSON.stringify({ mark }) }),
  vulns: (pid: number, severity = '', q = '', mark = '', limit = 20, offset = 0) =>
    request(`/api/vulnerabilities?project_id=${pid}&limit=${limit}&offset=${offset}&severity=${severity}&q=${encodeURIComponent(q)}&mark=${mark}`),
  tasks: (pid: number) => request(`/api/tasks?project_id=${pid}&limit=100`),
  monitorTasks: (pid: number) => request(`/api/tasks?project_id=${pid}&recurring=true&limit=100`),
  createTask: (t: any) => request('/api/tasks', { method: 'POST', body: JSON.stringify(t) }),
  updateTask: (id: number, t: any) => request(`/api/tasks/${id}`, { method: 'PUT', body: JSON.stringify(t) }),
  taskLogs: (id: number) => request(`/api/tasks/${id}/logs`),
  taskAction: (id: number, action: string) =>
    request(`/api/tasks/${id}/${action}`, { method: 'POST' }),
  taskRun: (id: number) => request(`/api/tasks/${id}/run`, { method: 'POST' }),
  taskDelete: (id: number) => request(`/api/tasks/${id}`, { method: 'DELETE' }),
  assetsClear: (type: string, pid: number) => request(`/api/assets/${type}?project_id=${pid}`, { method: 'DELETE' }),
  assetDelete: (type: string, id: number, project_id: number) =>
    request(`/api/assets/${type}/${id}?project_id=${project_id}`, { method: 'DELETE' }),
  // 数字资产（小程序/公众号/APP）：登记幂等（同类别同唯一标识已存在则刷新），编辑按 id
  digitalCreate: (pid: number, d: any) =>
    request('/api/digitals', { method: 'POST', body: JSON.stringify({ ...d, project_id: pid }) }),
  digitalUpdate: (pid: number, id: number, d: any) =>
    request(`/api/digitals/${id}?project_id=${pid}`, { method: 'PUT', body: JSON.stringify(d) }),
  deletedWebs: (pid: number, page = 1, size = 20) =>
    request(`/api/assets/deleted?project_id=${pid}&limit=${size}&offset=${(page - 1) * size}`),
  addDeletedWeb: (pid: number, asset_type: string, asset: string) =>
    request(`/api/assets/deleted?project_id=${pid}`, { method: 'POST', body: JSON.stringify({ asset_type, asset }) }),
  restoreDeletedWeb: (id: number, pid: number) =>
    request(`/api/assets/deleted/${id}?project_id=${pid}`, { method: 'DELETE' }),
  clearDeletedWebs: (pid: number) => request(`/api/assets/deleted?project_id=${pid}`, { method: 'DELETE' }),
  getWhitelist: () => request('/api/system/whitelist'),
  setWhitelist: (items: string[]) =>
    request('/api/system/whitelist', { method: 'PUT', body: JSON.stringify({ items }) }),
  getCustomPorts: () => request('/api/system/custom-ports'),
  setCustomPorts: (ports: string) =>
    request('/api/system/custom-ports', { method: 'PUT', body: JSON.stringify({ ports }) }),
  portOptions: () => request('/api/system/port-options'),
  importAssets: (project_id: number, content: string, type: string) =>
    request('/api/assets', { method: 'POST', body: JSON.stringify({ project_id, content, type }) }),
  ctCollect: (domain: string) => request('/api/subdomains/ct?domain=' + encodeURIComponent(domain)),
  changes: (pid: number, page = 1, size = 20, q = '', type = '', change = '') =>
    request(`/api/changes?project_id=${pid}&limit=${size}&offset=${(page - 1) * size}` +
      (q ? `&q=${encodeURIComponent(q)}` : '') + (type ? `&type=${type}` : '') + (change ? `&change=${change}` : '')),
  search: (pid: number, q: string) => request(`/api/search?project_id=${pid}&q=${encodeURIComponent(q)}`),
  plugins: () => request('/api/system/plugins'),
  sysLogs: () => request('/api/system/logs'),
  getProxy: () => request('/api/system/proxy'),
  getProxyHealth: () => request('/api/system/proxy-health'),
  systemLogs: (page = 1, size = 20, q = '', type = '') =>
    request(`/api/system/logs?limit=${size}&offset=${(page - 1) * size}` + (q ? `&q=${encodeURIComponent(q)}` : '') + (type ? `&type=${type}` : '')),
  systemLogsClear: () => request('/api/system/logs', { method: 'DELETE' }),
  setProxyHealth: (payload: { interval_sec?: number; enabled?: boolean; target?: string }) => request('/api/system/proxy-health', { method: 'PUT', body: JSON.stringify(payload) }),
  setProxy: (proxy: any) =>
    request('/api/system/proxy', { method: 'PUT', body: JSON.stringify(proxy) }),
  testProxy: (proxy: any, target: string) =>
    request('/api/system/proxy/test', { method: 'POST', body: JSON.stringify({ proxy, target }) }),
  getMapping: () => request('/api/system/mapping'),
  setMapping: (mapping: any) =>
    request('/api/system/mapping', { method: 'PUT', body: JSON.stringify(mapping) }),
  testMapping: (mapping: any, target: string) =>
    request('/api/system/mapping/test', { method: 'POST', body: JSON.stringify({ mapping, target }) }),
  mappingQuery: (project_id: number, target: string) =>
    request('/api/mapping/query', { method: 'POST', body: JSON.stringify({ project_id, target }) }),
  mappingQueryOrg: (project_id: number, org: string) =>
    request('/api/mapping/query-org', { method: 'POST', body: JSON.stringify({ project_id, org }) }),
  // 代码/文档泄露检测（0.zone query_type=code）：查询预览 + 勾选入库为 type=codeleak 弱点
  leakQuery: (query: string, page?: number) =>
    request('/api/leak/query', { method: 'POST', body: JSON.stringify({ query, page }) }),
  leakImport: (project_id: number, items: any[]) =>
    request('/api/leak/import', { method: 'POST', body: JSON.stringify({ project_id, items }) }),
  // 网盘泄露检测（盘他 panothers.com 聚合搜索，无需 Key）：查询预览 + 勾选入库为 type=panleak 弱点
  panQuery: (params: any) =>
    request('/api/pan/query', { method: 'POST', body: JSON.stringify(params) }),
  panImport: (project_id: number, items: any[]) =>
    request('/api/pan/import', { method: 'POST', body: JSON.stringify({ project_id, items }) }),
  panResolve: (project_id: number) =>
    request(`/api/pan/resolve?project_id=${project_id}`, { method: 'POST' }),
  vulnRules: (params: string) => request(`/api/vuln-rules?${params}`),
  vulnRuleStats: () => request('/api/vuln-rules/stats'),
  getVulnRule: (id: number) => request(`/api/vuln-rules/${id}`),
  toggleVulnRule: (id: number, enabled: boolean) =>
    request(`/api/vuln-rules/${id}/toggle`, { method: 'POST', body: JSON.stringify({ enabled }) }),
  bulkToggleVulnRules: (severities: string[], enabled: boolean) =>
    request('/api/vuln-rules/bulk-toggle', { method: 'POST', body: JSON.stringify({ severities, enabled }) }),
  deleteVulnRule: (id: number) => request(`/api/vuln-rules/${id}`, { method: 'DELETE' }),
  clearVulnRules: () => request(`/api/vuln-rules`, { method: 'DELETE' }),
  testVulnRule: (id: number, target: string) =>
    request(`/api/vuln-rules/${id}/test`, { method: 'POST', body: JSON.stringify({ target }) }),
  pocFiles: (path: string) => request(`/api/poc-files?path=${encodeURIComponent(path)}`),
  pocMkdir: (path: string) =>
    request('/api/poc-files/mkdir', { method: 'POST', body: JSON.stringify({ path }) }),
  pocSave: (path: string, content: string) =>
    request('/api/poc-files/save', { method: 'POST', body: JSON.stringify({ path, content }) }),
  pocDelete: (path: string) =>
    request(`/api/poc-files?path=${encodeURIComponent(path)}`, { method: 'DELETE' }),
  pocImport: (path: string) =>
    request('/api/poc-files/import', { method: 'POST', body: JSON.stringify({ path }) }),
  getWatcher: () => request('/api/vuln-rules/watcher'),
  setWatcher: (cfg: any) =>
    request('/api/vuln-rules/watcher', { method: 'PUT', body: JSON.stringify(cfg) }),
  getRuleSources: () => request('/api/vuln-rules/sources'),
  setRuleSources: (cfg: any) =>
    request('/api/vuln-rules/sources', { method: 'PUT', body: JSON.stringify(cfg) }),
  updateRuleSources: () =>
    request('/api/vuln-rules/sources/update', { method: 'POST' }),
  getRuleSettings: () => request('/api/vuln-rules/settings'),
  setRuleSettings: (s: any) =>
    request('/api/vuln-rules/settings', { method: 'PUT', body: JSON.stringify(s) }),
  getWihSettings: () => request('/api/wih/settings'),
  weaknesses: (pid: number, page = 1, size = 20, q = '', type = '', mark = '') =>
    request(`/api/weaknesses?project_id=${pid}&limit=${size}&offset=${(page - 1) * size}` +
      (q ? `&q=${encodeURIComponent(q)}` : '') + (type ? `&type=${type}` : '') + (mark ? `&mark=${mark}` : '')),
  weaknessDelete: (id: number) => request(`/api/weaknesses/${id}`, { method: 'DELETE' }),
  weaknessMark: (id: number, mark: string) => request(`/api/weaknesses/${id}/mark`, { method: 'PUT', body: JSON.stringify({ mark }) }),
  weaknessAI: (id: number) => request(`/api/weaknesses/${id}/ai-analyze`, { method: 'POST' }),
  weaknessAIAll: (pid: number, type = '') => request(`/api/weaknesses/ai-analyze-all?project_id=${pid}` + (type ? `&type=${type}` : ''), { method: 'POST' }),
  aiQueueStatus: () => request('/api/system/ai/queue'),
  weaknessClear: (pid: number, type = '') => request(`/api/weaknesses?project_id=${pid}` + (type ? `&type=${type}` : ''), { method: 'DELETE' }),
  getWeaknessSettings: () => request('/api/weakness/settings'),
  getDomainConsistency: () => request('/api/system/domain-consistency'),
  setDomainConsistency: (enabled: boolean) => request('/api/system/domain-consistency', { method: 'PUT', body: JSON.stringify({ enabled }) }),
  domainCleanup: (roots: string[]) => request('/api/system/domain-consistency/cleanup', { method: 'POST', body: JSON.stringify({ roots }) }),
  setWeaknessSettings: (cfg: any) => request('/api/weakness/settings', { method: 'PUT', body: JSON.stringify(cfg) }),
  setSensSub: (sub: any) => request('/api/weakness/senssub', { method: 'PUT', body: JSON.stringify(sub) }),
  // 立即更新 = 先保存当前界面配置（含刚勾选未保存的文件）再拉取
  updateSensSub: (sub: any) => request('/api/weakness/senssub', { method: 'PUT', body: JSON.stringify({ ...sub, update: true }) }),
  discoverSensSub: (base: string) => request('/api/weakness/senssub/discover', { method: 'POST', body: JSON.stringify({ base }) }),
  sensSubWords: (q: string, offset = 0) => request('/api/weakness/senssub/words?q=' + encodeURIComponent(q) + '&offset=' + offset + '&limit=100'),
  sensSubWordsAdd: (words: string[]) => request('/api/weakness/senssub/words', { method: 'POST', body: JSON.stringify({ words }) }),
  sensSubWordsDel: (words: string[]) => request('/api/weakness/senssub/words', { method: 'DELETE', body: JSON.stringify({ words }) }),
  sensSubWordsClear: () => request('/api/weakness/senssub/words/clear', { method: 'POST' }),
  sensSubExcludes: (q = '') => request('/api/weakness/senssub/excludes?q=' + encodeURIComponent(q)),
  sensSubExcludesRestore: (words: string[]) => request('/api/weakness/senssub/excludes/restore', { method: 'POST', body: JSON.stringify({ words }) }),
  setWihSettings: (cfg: any) =>
    request('/api/wih/settings', { method: 'PUT', body: JSON.stringify(cfg) }),
  testWih: (target: string) =>
    request('/api/wih/test', { method: 'POST', body: JSON.stringify({ target }) }),
};
