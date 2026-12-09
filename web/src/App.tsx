import { Fragment, createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { api, API, setToken, getToken, getRole, setRole, canWrite, isAdmin } from './api';
import './index.css';

type Project = { id: number; name: string; description: string };
type AskState = { title: string; placeholder?: string; confirmOnly?: boolean; resolve: (v: any) => void } | null;
let askHandler: ((opts: { title: string; placeholder?: string; confirmOnly?: boolean }, resolve: (v: any) => void) => void) | null = null;
function askText(title: string, placeholder = ''): Promise<string | null> { return new Promise((resolve) => { if (!askHandler) return resolve(null); askHandler({ title, placeholder }, resolve); }); }
function askConfirm(title: string): Promise<boolean> { return new Promise((resolve) => { if (!askHandler) return resolve(false); askHandler({ title, confirmOnly: true }, resolve); }); }
function AskDialog() { const [st, setSt] = useState<AskState>(null); const [val, setVal] = useState('');
  useEffect(() => { askHandler = (opts, resolve) => { setVal(''); setSt({ ...opts, resolve }); }; return () => { askHandler = null; }; }, []);
  if (!st) return null; const close = (v: any) => { const r = st.resolve; setSt(null); r(v); };
  return (<div className="modal" style={{ zIndex: 50 }}><div className="modal-body" style={{ maxWidth: 420 }} onClick={(e) => e.stopPropagation()}>
    <div className="card-title">{st.title}</div><div className="form">
      {!st.confirmOnly && <input autoFocus placeholder={st.placeholder || ''} value={val} onChange={(e) => setVal(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') close(val.trim() || null); }} />}
      <div className="toolbar"><button onClick={() => close(st.confirmOnly ? true : (val.trim() || null))}>确定</button><button onClick={() => close(st.confirmOnly ? false : null)}>取消</button></div>
    </div></div></div>); }

function Card({ title, children }: { title?: string; children: ReactNode }) { return (<div className="card">{title && <div className="card-title">{title}</div>}{children}</div>); }
// 长文本列省略截断（配合 CSS .tbl td.ell）：nowrap 下不截断会把行高/表格撑爆
const ELLIPSIS_COLS = new Set(['url', 'web_url', 'page_url', 'target', 'targets', 'banner', 'file_path', 'asset', 'value', 'description', 'app_url', 'icon_url', 'ext_info']);
// Table 可选支持复选框列（selectable + selected/onSelect）：批量操作场景（资产管理批量删除等）
// 列宽拖拽：th 右缘热区按住左右拖动调整列宽；双击表头宽度复位。
// 宽度按「列组合指纹」记忆到 localStorage（同一列表翻页/刷新保持）。
// 注意：此处不得使用 Hooks（原实现循环里 useRef，切换页签列数变化导致
// Hooks 数量不稳 → React「Rendered more hooks」渲染崩溃，页面白屏报错）
const tblWidthKey = (cols: string[]) => 'tblw:' + cols.join(',');
const loadSavedWidths = (cols: string[]): Record<string, string> => { try { return JSON.parse(localStorage.getItem(tblWidthKey(cols)) || '{}'); } catch { return {}; } };
const saveWidths = (cols: string[], saved: Record<string, string>) => { try { localStorage.setItem(tblWidthKey(cols), JSON.stringify(saved)); } catch { /* 配额满忽略 */ } };
const startColDrag = (e: React.MouseEvent, cols: string[]) => {
  const th = (e.currentTarget as HTMLElement).closest('th'); if (!th) return;
  e.preventDefault(); e.stopPropagation();
  const i = Array.prototype.indexOf.call(th.parentElement!.children, th);
  const x0 = e.clientX, w0 = th.offsetWidth;
  const saved = loadSavedWidths(cols);
  const move = (ev: MouseEvent) => { th.style.width = Math.max(40, w0 + ev.clientX - x0) + 'px'; };
  const up = () => {
    document.removeEventListener('mousemove', move);
    document.removeEventListener('mouseup', up);
    document.body.style.cursor = '';
    if (cols[i]) { saved[cols[i]] = th.style.width; saveWidths(cols, saved); }
  };
  document.body.style.cursor = 'col-resize';
  document.addEventListener('mousemove', move);
  document.addEventListener('mouseup', up);
};
const resetColWidth = (e: React.MouseEvent, cols: string[]) => {
  const th = (e.currentTarget as HTMLElement); // onDoubleClick 绑在 th 上
  const i = Array.prototype.indexOf.call(th.parentElement!.children, th);
  th.style.width = '';
  const saved = loadSavedWidths(cols);
  if (cols[i]) { delete saved[cols[i]]; saveWidths(cols, saved); }
};

function Table({ cols, rows, onRow, actions, selectable, selected, onSelect }: { cols: string[]; rows: any[]; onRow?: (r: any) => void; actions?: (r: any) => ReactNode;
  selectable?: boolean; selected?: Set<any>; onSelect?: (id: any, on: boolean) => void }) {
  const allSel = !!selectable && rows.length > 0 && rows.every((r) => selected?.has(r.id));
  const span = cols.length + (actions ? 1 : 0) + (selectable ? 1 : 0);
  const tblRef = useRef<HTMLTableElement | null>(null);
  // 恢复记忆的列宽（渲染后应用；依赖 cols——页签切换时按新列组合恢复）
  useEffect(() => {
    const saved = loadSavedWidths(cols);
    const ths = tblRef.current?.querySelectorAll('thead th') || [];
    cols.forEach((c, i) => { const w = saved[c]; const th = ths[selectable ? i + 1 : i]; if (th && w) (th as HTMLElement).style.width = w; });
  }, [cols, selectable]);
  return (<table className="tbl" ref={tblRef}><thead><tr>{selectable && <th style={{ width: 30 }}><input type="checkbox" title="全选本页" checked={allSel} onChange={(e) => rows.forEach((r) => onSelect?.(r.id, e.target.checked))} /></th>}{cols.map((c) => <th key={c} onDoubleClick={(e) => resetColWidth(e, cols)}><span className="th-label">{label(c)}</span><span className="col-resizer" title="拖拽调整列宽，双击表头复位" onMouseDown={(e) => startColDrag(e, cols)} /></th>)}{actions && <th style={{ textAlign: 'right' }}>操作</th>}</tr></thead>
    <tbody>{rows.length === 0 && <tr><td colSpan={span} className="empty">暂无数据</td></tr>}
    {rows.map((r, i) => (<tr key={i} onClick={() => onRow?.(r)} className={onRow ? 'clickable' : ''}>
      {selectable && <td style={{ width: 30 }} onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={selected?.has(r.id) || false} onChange={(e) => onSelect?.(r.id, e.target.checked)} /></td>}
      {cols.map((k) => { const v = (r as any)[k]; const body = TIME_COLS.has(k) ? cell(fmtTime(v)) : (k === 'status' && STATUS_SET.has(v) ? <span className={`status st-${v}`}>{label(v)}</span> : (k === 'severity' && SEV_CLASS[v] ? <SevTag sev={v} /> : cell(v))); return ELLIPSIS_COLS.has(k) && typeof v === 'string' && v ? <td key={k} className="ell" title={v}>{body}</td> : <td key={k}>{body}</td>; })}
      {actions && <td className="row-act" onClick={(e) => e.stopPropagation()}>{actions(r)}</td>}</tr>))}</tbody></table>); }
// fmtTime 时间列展示统一转换：后端存储为 UTC（SQLite CURRENT_TIMESTAMP），
// 展示为本地时区 24 小时制（浏览器时区，即中国时区环境显示北京时间）；解析失败原样返回
function fmtTime(s: any): string {
  if (typeof s !== 'string' || !s) return s;
  if (!s.includes('T')) return s; // 后端已存中国时区 24 小时制，直接展示
  const t = new Date(s); // 兼容历史 time.Time 带偏移格式：规范为本地 24 小时制
  if (isNaN(t.getTime())) return s;
  const p = (n: number) => String(n).padStart(2, '0');
  return `${t.getFullYear()}-${p(t.getMonth() + 1)}-${p(t.getDate())} ${p(t.getHours())}:${p(t.getMinutes())}:${p(t.getSeconds())}`;
}
const TIME_COLS = new Set(['created_at', 'first_seen', 'last_seen', 'started_at', 'ended_at', 'last_probe', 'updated_at']);
const STATUS_SET = new Set(['running', 'pending', 'paused', 'done', 'failed', 'canceled']); // 任务状态徽章
function cell(v: any): ReactNode { if (v === null || v === undefined || v === '') return <span className="muted">-</span>;
  if (typeof v === 'string' && LABEL_MAP[v]) return label(v); if (typeof v === 'boolean') return v ? '✔' : '✘';
  if (typeof v === 'object') return JSON.stringify(v).slice(0, 80); const s = String(v); return s.length > 80 ? s.slice(0, 80) + '…' : s; }

// NumInput 手动输入模式的正整数输入框：实时过滤非数字字符与前导零、超上限截断，
// 失焦时为空/0 则回落到 min。type=text + 数字键盘（type=number 会静默吞掉非法字符且允许 e/-）。
function NumInput({ value, onChange, min = 1, max, width, placeholder, deferCommit }: { value: number; onChange: (v: number) => void; min?: number; max?: number; width?: number; placeholder?: string; deferCommit?: boolean }) {
  const sanitize = (s: string): number => {
    const digits = s.replace(/\D/g, '').replace(/^0+/, '');
    if (digits === '') return 0;
    let n = parseInt(digits, 10);
    if (max && n > max) n = max;
    return n;
  };
  // deferCommit：输入过程中只存草稿，失焦或回车才提交（避免逐键触发外部副作用，如翻页处改每页条数即重拉列表）
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');
  const shown = deferCommit && editing ? draft : String(value || '');
  const commit = () => {
    setEditing(false);
    const n = sanitize(draft);
    onChange(n || min); // 清空失焦回落 min（与即时模式一致）
  };
  return <input type="text" inputMode="numeric" placeholder={placeholder}
    value={shown} style={width ? { width } : undefined}
    onFocus={() => { if (deferCommit) { setEditing(true); setDraft(String(value || '')); } }}
    onChange={(e) => { if (deferCommit) { setEditing(true); setDraft(e.target.value); } else onChange(sanitize(e.target.value)); }}
    onBlur={() => { if (deferCommit) { if (editing) commit(); } else if (!value) onChange(min); }}
    onKeyDown={(e) => { if (deferCommit && e.key === 'Enter') { e.preventDefault(); (e.target as HTMLInputElement).blur(); } }} />;
}

// 分页：每页条数与后端 limit/offset 对应；每页条数在翻页处可调（localStorage 持久化，后端上限 1000，界面限 1-500）
const PAGE_SIZE_DEFAULT = 20;
function usePageSize(): [number, (n: number) => void] {
  const [size, setSizeState] = useState<number>(() => {
    const v = parseInt(localStorage.getItem('cysec.pageSize') || '', 10);
    return v >= 1 && v <= 500 ? v : PAGE_SIZE_DEFAULT;
  });
  const setSize = (n: number) => {
    const v = Math.min(500, Math.max(1, n || PAGE_SIZE_DEFAULT));
    localStorage.setItem('cysec.pageSize', String(v));
    setSizeState(v);
  };
  return [size, setSize];
}
function Pager({ total, page, setPage, size, setSize }: { total: number; page: number; setPage: (p: number) => void; size?: number; setSize?: (n: number) => void }) {
  const ps = size || PAGE_SIZE_DEFAULT;
  const pages = Math.max(1, Math.ceil(total / ps));
  if (total <= ps) {
    if (!setSize) return null;
    // 单页即可容纳时只保留每页条数调节（失焦提交）
    return (<div className="pager">
      <span className="muted">每页 <NumInput width={56} value={ps} min={1} max={500} deferCommit onChange={(v) => { setSize(Math.max(1, v || PAGE_SIZE_DEFAULT)); setPage(1); }} /> 条</span>
    </div>);
  }
  const cur = Math.min(Math.max(1, page), pages);
  const start = Math.max(1, Math.min(cur - 2, pages - 4));
  const nums: number[] = []; for (let i = start; i <= Math.min(pages, start + 4); i++) nums.push(i);
  return (<div className="pager">
    <button disabled={cur <= 1} onClick={() => setPage(cur - 1)}>‹ 上一页</button>
    {start > 1 && <><button className={cur === 1 ? 'active' : ''} onClick={() => setPage(1)}>1</button>{start > 2 && <span className="muted">…</span>}</>}
    {nums.map((p) => <button key={p} className={p === cur ? 'active' : ''} onClick={() => setPage(p)}>{p}</button>)}
    {start + 4 < pages && <><span className="muted">…</span><button className={cur === pages ? 'active' : ''} onClick={() => setPage(pages)}>{pages}</button></>}
    <button disabled={cur >= pages} onClick={() => setPage(cur + 1)}>下一页 ›</button>
    <span className="muted">第 {cur}/{pages} 页</span>
    {setSize && <span className="muted">每页 <NumInput width={56} value={ps} min={1} max={500} deferCommit onChange={(v) => { setSize(Math.max(1, v || PAGE_SIZE_DEFAULT)); setPage(1); }} /> 条</span>}
  </div>);
}
// 通用中英文标签映射
const LABEL_MAP: Record<string, string> = {
  severity: '风险等级', vuln_id: '漏洞编号', name: '名称', ip: 'IP', port: '端口', url: 'URL',
  username: '用户名', action: '动作', object: '对象',
  component: '组件', mark: '标记', id: 'ID', source: '来源', rule_id: '规则编号', tags: '标签',
  supported: '可执行', enabled: '启用', status: '状态', progress: '进度', mode: '模式',
  scan_interval: '周期', created_by: '创建人', created_at: '创建时间', ended_at: '结束时间',
  first_seen: '发现时间', last_seen: '最近命中',
  next_run: '下次执行', targets: '目标', network: '网络类型', alive: '存活',
  probe_method: '探测方式', latency_ms: '延迟(ms)', risk_score: '风险评分', cname: 'CNAME',
  protocol: '协议', service: '服务', version: '版本', category: '分类', banner: 'Banner',
  status_code: '状态码', title: '标题', server: '服务器', tech: '技术栈',
  content_type: '内容类型', resp_size: '响应大小', domain: '域名', is_dir: '目录',
  size: '大小', mod_time: '修改时间', last_update: '上次更新', last_result: '上次结果',
  change: '变化', asset_type: '资产类型', asset: '资产', detail: '详情',
  web_url: '所属站点', anchor: '锚文本', evidence: '命中内容',
  page_url: '所属页面', page_title: '标题',
  client_ip: '来源 IP', result: '结果',
  type: '类型',
  kind: '类别', app_id: 'AppID/包名', wechat_id: '微信号', fake_id: 'FakeID', platform: '平台',
  owner: '主体单位', icp: '备案号', service_type: '服务类型', code: 'Code',
  icon_url: '图标', app_url: '链接/下载', description: '简介', ext_info: '扩展信息', remark: '备注',
  miniprogram: '小程序', official_account: '公众号',
  darklink: '暗链', brokenlink: '坏链', sensword: '敏感字', wih: '敏感信息', codeleak: '泄露', panleak: '网盘',
  critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息',
  confirmed: '实报', false_positive: '误报', ignored: '忽略',
  running: '运行中', pending: '排队中', paused: '已暂停', done: '已完成', failed: '失败', canceled: '已终止',
  quick: '快速', standard: '标准', deep: '深度', nuclei: 'Nuclei', xray: 'XRay', afrog: 'Afrog',
  true: '是', false: '否', add: '新增', remove: '移除', '-': '-',
};

function label(key: string): string { return LABEL_MAP[key] || key; }

const SEV_CLASS: Record<string, string> =  { critical: 'sev-critical', high: 'sev-high', medium: 'sev-medium', low: 'sev-low', info: 'sev-info' };
export function SevTag({ sev }: { sev: string }) { return <span className={`sev ${SEV_CLASS[sev] || 'sev-info'}`}>{label(sev)}</span>; }

// SSE 实时事件流：后端数据变化（assets/vulns/weaknesses/tasks）推送触发面板刷新，
// 高频轮询降级为 30s 兜底；EventSource 断线自动重连，不可用时静默回退纯轮询
const SSEContext = createContext<Record<string, number>>({});
function useTopicTick(topic: string): number { return useContext(SSEContext)[topic] || 0; }
export function SSEProvider({ children }: { children: ReactNode }) {
  const [ticks, setTicks] = useState<Record<string, number>>({});
  useEffect(() => {
    const tok = getToken();
    if (!tok) return;
    let es: EventSource | null = null;
    try {
      es = new EventSource(`${API}/api/events?token=${encodeURIComponent(tok)}`);
      es.onmessage = (e) => { try { const d = JSON.parse(e.data); if (d && d.topic) setTicks((p) => ({ ...p, [d.topic]: (p[d.topic] || 0) + 1 })); } catch { /* 忽略坏帧 */ } };
    } catch { /* SSE 不可用：回退轮询兜底 */ }
    return () => { es?.close(); };
  }, []);
  return <SSEContext.Provider value={ticks}>{children}</SSEContext.Provider>;
}

function Login({ onOk }: { onOk: () => void }) { const [u, setU] = useState('admin'); const [p, setP] = useState(''); const [err, setErr] = useState('');
  const submit = async (e: React.FormEvent) => { e.preventDefault(); try { const r = await api.login(u, p); setToken(r.token); setRole(r.role || 'viewer'); onOk(); } catch (ex: any) { setErr(ex.message); } };
  return (<div className="login-wrap"><form className="login" onSubmit={submit}><h2>Cysec-Scan</h2>
    <input placeholder="用户名" value={u} onChange={(e) => setU(e.target.value)} /><input placeholder="密码" type="password" value={p} onChange={(e) => setP(e.target.value)} />
    {err && <div className="err">{err}</div>}<button type="submit">登录</button></form></div>); }

function Dashboard({ pid }: { pid: number }) { const [stats, setStats] = useState<any>(null);
  const [recentVulns, setRecentVulns] = useState<any[]>([]); const [recentWeak, setRecentWeak] = useState<any[]>([]);
  // 实时刷新：SSE 事件驱动（资产/漏洞/弱点变化亚秒推送）+ 30s 轮询兜底
  const tkAssets = useTopicTick('assets'); const tkVulns = useTopicTick('vulns'); const tkWeak = useTopicTick('weaknesses');
  useEffect(() => {
    const load = () => { api.stats(pid).then(setStats).catch(() => undefined); };
    load();
    const t = setInterval(load, 30000);
    return () => clearInterval(t);
  }, [pid, tkAssets, tkVulns, tkWeak]);
  useEffect(() => {
    const load = () => {
      api.vulns(pid, '', '', '', 6, 0).then((d) => setRecentVulns(d.items || [])).catch(() => undefined);
      api.weaknesses(pid, 1, 6).then((d) => setRecentWeak(d.items || [])).catch(() => undefined);
    };
    load();
    const t = setInterval(load, 30000);
    return () => clearInterval(t);
  }, [pid, tkVulns, tkWeak]);
  // 模块自定义排序：拖拽调整仪表盘模块位置（localStorage 持久化，恢复默认一键还原）
  const DASH_DEFAULT = ['stats', 'vuln', 'weak', 'recentVuln', 'recentWeak', 'quick'];
  const [order, setOrder] = useState<string[]>(() => { try { const o = JSON.parse(localStorage.getItem('dash_layout') || 'null'); return Array.isArray(o) && o.length ? o.filter((x: string) => DASH_DEFAULT.includes(x)) : DASH_DEFAULT; } catch { return DASH_DEFAULT; } });
  const [editing, setEditing] = useState(false);
  const [dragMod, setDragMod] = useState('');
  const [overMod, setOverMod] = useState('');
  const persist = (o: string[]) => { setOrder(o); localStorage.setItem('dash_layout', JSON.stringify(o)); };
  const onDropMod = (target: string) => {
    if (!dragMod || dragMod === target) { setDragMod(''); setOverMod(''); return; }
    const o = order.filter((x) => x !== dragMod);
    o.splice(o.indexOf(target), 0, dragMod);
    persist(o); setDragMod(''); setOverMod('');
  };
  if (!stats) return <div>加载中…</div>;
  const sev = stats.vuln_by_severity || {};
  const wk = stats.weakness_by_type || {};
  // 每行内联"（实报a/误报b/未标记c）"细分：mks = {等级/类型: {confirmed, false_positive, '': n}}
  const sevMarks = stats.vuln_by_severity_marks || {};
  const wkMarks = stats.weakness_by_type_marks || {};
  const markBits = (m: any) => {
    const c = (m && m.confirmed) || 0, f = (m && m.false_positive) || 0, u = (m && m['']) || 0;
    return <span className="mark-bits">（<span className="bit-ok">实报{c}</span>/<span className="bit-err">误报{f}</span>/未标记{u}）</span>;
  };
  const cards = [['IP 资产', stats.ips], ['域名', stats.domains], ['端口', stats.ports], ['Web 资产', stats.web], ['URL', stats.urls], ['漏洞', stats.vulns], ['弱点', stats.weaknesses]] as [string, number][];
  const modProps = (id: string) => ({
    className: 'card dash-module ' + (overMod === id && dragMod !== id ? 'drag-over ' : '') + (id === 'stats' ? 'dash-s12' : id.startsWith('recent') ? 'dash-s6' : 'dash-s4'),
    draggable: editing,
    onDragStart: () => setDragMod(id),
    onDragEnd: () => { setDragMod(''); setOverMod(''); },
    onDragOver: (e: any) => { e.preventDefault(); setOverMod(id); },
    onDragLeave: () => setOverMod(''),
    onDrop: (e: any) => { e.preventDefault(); onDropMod(id); },
  });
  const title = (t: string) => (<div className="card-title">{editing && <span className="drag-handle">⠿</span>}{t}</div>);
  const modules: Record<string, ReactNode> = {
    stats: (<div {...modProps('stats')}><div className="grid" style={{ margin: 0 }}>{cards.map(([l, v]) => (<div key={l} className="card" style={{ marginBottom: 0 }}><div className="stat-num">{v}</div><div className="stat-label">{l}</div></div>))}</div></div>),
    vuln: (<div {...modProps('vuln')}>{title('漏洞风险（实时）')}<div className="sev-list">{['critical', 'high', 'medium', 'low', 'info'].map((x) => (<div key={x} className="sev-row"><SevTag sev={x} /><b>{sev[x] || 0}{markBits(sevMarks[x])}</b></div>))}
      <div className="sev-row"><span className="muted">未研判</span><b>{stats.vuln_unmarked || 0}</b></div></div></div>),
    weak: (<div {...modProps('weak')}>{title('弱点分布（实时）')}<div className="sev-list">
      <div className="sev-row"><span className="pill"><span className="dot" />暗链</span><b>{wk.darklink || 0}{markBits(wkMarks.darklink)}</b></div>
      <div className="sev-row"><span className="pill"><span className="dot" />坏链</span><b>{wk.brokenlink || 0}{markBits(wkMarks.brokenlink)}</b></div>
      <div className="sev-row"><span className="pill"><span className="dot" />敏感字</span><b>{wk.sensword || 0}{markBits(wkMarks.sensword)}</b></div>
      <div className="sev-row"><span className="pill"><span className="dot" />敏感信息</span><b>{wk.wih || 0}{markBits(wkMarks.wih)}</b></div>
      <div className="sev-row"><span className="muted">未研判</span><b>{stats.weakness_unmarked || 0}</b></div></div></div>),
    recentVuln: (<div {...modProps('recentVuln')}>{title('最近漏洞（实时）')}{recentVulns.length === 0 ? <div className="muted">暂无数据</div> : (<table className="tbl"><tbody>
      {recentVulns.map((v: any) => (<tr key={v.id}><td style={{ width: 70 }}><SevTag sev={v.severity} /></td>
        <td style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis' }}>{v.name}</td>
        <td className="muted" style={{ maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis' }}>{v.url || v.ip}</td>
        <td style={{ width: 60 }}>{v.mark ? MARK_LABEL[v.mark] || v.mark : <span className="muted">-</span>}</td></tr>))}</tbody></table>)}</div>),
    recentWeak: (<div {...modProps('recentWeak')}>{title('最近弱点（实时）')}{recentWeak.length === 0 ? <div className="muted">暂无数据</div> : (<table className="tbl"><tbody>
      {recentWeak.map((w: any) => (<tr key={w.id}><td style={{ width: 80 }}><span className="pill">{label(w.type)}</span></td>
        <td style={{ maxWidth: 240, overflow: 'hidden', textOverflow: 'ellipsis' }}>{w.anchor || w.detail}</td>
        <td className="muted" style={{ maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis' }}>{w.web_url}</td>
        <td style={{ width: 60 }}>{w.mark ? MARK_LABEL[w.mark] || w.mark : <span className="muted">-</span>}</td></tr>))}</tbody></table>)}</div>),
    quick: (<div {...modProps('quick')}>{title('快速开始')}<ol className="hint"><li>创建项目并导入授权资产</li><li>创建扫描任务（勾选执行内容：资产收集 / 漏洞扫描 / 弱点检测 / 存活检测）</li><li>查看 IP → 端口 → Web → 漏洞 / 弱点</li><li>导出报告</li></ol></div>),
  };
  const shown = order.length ? order : DASH_DEFAULT;
  return (<div>
    <div className="toolbar"><span className="muted">每 5 秒实时刷新</span>
      <button className={editing ? 'active' : ''} onClick={() => setEditing(!editing)}>{editing ? '完成布局' : '自定义布局'}</button>
      {editing && <button onClick={() => persist(DASH_DEFAULT)}>恢复默认</button>}
      {editing && <span className="muted">拖动模块标题区调整位置，松手即保存</span>}</div>
    <div className={editing ? 'dash-grid dash-editing' : 'dash-grid'}>{shown.map((id) => <Fragment key={id}>{modules[id]}</Fragment>)}</div></div>); }

const ASSET_TABS = [['ip', 'IP'], ['domain', '域名'], ['port', '端口/服务'], ['web', 'Web 资产'],
  ['miniprogram', '小程序'], ['official_account', '公众号'], ['app', 'APP']] as [string, string][];
// 资产页签值 -> 导出接口 type（ips/domains/ports/webs/miniprograms/official_accounts/apps）
const ASSET_EXPORT_TYPE: Record<string, string> = { ip: 'ips', domain: 'domains', port: 'ports', web: 'webs',
  miniprogram: 'miniprograms', official_account: 'official_accounts', app: 'apps' };
// 数字资产三类（小程序/公众号/APP）：人工登记管理，无法扫描发现；与后端 DigitalKinds 对应
const DIGITAL_KINDS = new Set(['miniprogram', 'official_account', 'app']);

function Assets({ pid }: { pid: number }) {
  const [tab, setTab] = useState('ip');
  const [fpText, setFpText] = useState(''); const [fpMsg, setFpMsg] = useState('');
  const [fpSrvText, setFpSrvText] = useState('');
  const [fpTechText, setFpTechText] = useState('');
  const [scopeText, setScopeText] = useState(''); const [scopeMsg, setScopeMsg] = useState('');
  useEffect(() => { api.getFPAssets(pid).then((r) => setFpText((r.items || []).join('\n'))).catch(() => undefined); api.getFPServers(pid).then((r) => setFpSrvText((r.items || []).join('\n'))).catch(() => undefined); api.getFPTechs(pid).then((r) => setFpTechText((r.items || []).join('\n'))).catch(() => undefined); api.getScopeAssets(pid).then((r) => setScopeText((r.items || []).join('\n'))).catch(() => undefined); setFpMsg(''); setScopeMsg(''); }, [pid]);
  const splitFPEntries = (text: string) => text.split('\n').flatMap((line: string) => line.split(/[\s,，、;；]+/)).map((x: string) => x.trim()).filter(Boolean);
  // 服务器类型/技术栈专用：空格是值的组成部分（多词类型如 "Lego Server"），仅换行/逗号分隔——
  // 若按空格拆条，保存后回显会用换行连接，表现为"输入空格自动换行"且多词值永远匹配不上
  const splitFPList = (text: string) => text.split('\n').flatMap((line: string) => line.split(/[,，、;；]+/)).map((x: string) => x.trim()).filter(Boolean);
  const saveScope = async () => {
    try {
      const r = await api.setScopeAssets(pid, splitFPEntries(scopeText)); const c = r.cleaned || {};
      const n = (c.ips || 0) + (c.domains || 0) + (c.webs || 0) + (c.urls || 0);
      setScopeMsg((r.items || []).length
        ? '已保存（仅收录范围内的 IP/域名）' + (n > 0 ? '；已清理范围外存量：IP ' + (c.ips || 0) + ' / 域名 ' + (c.domains || 0) + ' / Web ' + (c.webs || 0) + ' / URL ' + (c.urls || 0) : '')
        : '已清空范围限制（后续采集不再限定范围）');
    } catch (e: any) { setScopeMsg(e.message); }
  };
  const saveFP = async () => {
    const items = fpText.split('\n').map((x: string) => x.trim()).filter(Boolean);
    const servers = splitFPList(fpSrvText);   // 换行/逗号分隔；空格保留在值内（多词类型如 Lego Server）
    const techs = splitFPList(fpTechText);
    try {
      const r = await api.setFPAssets(pid, items); const c = r.cleaned || {};
      const n = (c.ips || 0) + (c.domains || 0) + (c.webs || 0) + (c.urls || 0);
      let msg = '已保存（后续命中不再入库）' + (n > 0 ? '；已清理存量：IP ' + (c.ips || 0) + ' / 域名 ' + (c.domains || 0) + ' / Web ' + (c.webs || 0) + ' / URL ' + (c.urls || 0) : '');
      try {
        const rs = await api.setFPServers(pid, servers); const cs = rs.cleaned || {};
        if (cs.webs > 0) msg += '；服务器类型清理 Web ' + cs.webs;
      } catch (e: any) { msg += '；服务器类型保存/清理失败: ' + e.message; }
      try {
        const rt = await api.setFPTechs(pid, techs); const ct = rt.cleaned || {};
        if (ct.webs > 0) msg += '；技术栈清理 Web ' + ct.webs;
      } catch (e: any) { msg += '；技术栈保存/清理失败: ' + e.message; }
      setFpMsg(msg);
    } catch (e: any) { setFpMsg(e.message); }
  };
  const [q, setQ] = useState('');
  const [pg, setPg] = useState(1);
  const [pSize, setPSize] = usePageSize();
  const [data, setData] = useState<any>({ items: [], total: 0 });
  const [detail, setDetail] = useState<any>(null);
  const [dlg, setDlg] = useState<any>(null);       // 数字资产登记/编辑弹窗 {kind, edit?}
  const [dDetail, setDDetail] = useState<any>(null); // 数字资产详情行
  const [refreshKey, setRefreshKey] = useState(0);
  const [sel, setSel] = useState<Set<any>>(new Set()); // 批量选择（按行 id；换页/换页签自动清空）
  const tkAssets = useTopicTick('assets');

  useEffect(() => {
    api.listAssets(pid, tab, q, pSize, (pg - 1) * pSize).then((d) => {
      setData(d);
      if (!(d.items || []).length && pg > 1) setPg(pg - 1); // 删除后当前页为空则回退
    }).catch(() => undefined);
  }, [pid, tab, q, pg, pSize, refreshKey, tkAssets]);
  // 换页/换页签/换项目/换搜索词时清空选择（刷新不清，避免事件驱动刷新打断勾选）
  useEffect(() => { setSel(new Set()); }, [pid, tab, q, pg, pSize]);

  const toggleSel = (id: any, on: boolean) => setSel((prev) => { const n = new Set(prev); if (on) n.add(id); else n.delete(id); return n; });
  const doBatchDelete = async () => {
    const ids = [...sel];
    if (!ids.length) return;
    if (!(await askConfirm(`确认删除所选 ${ids.length} 条资产？将记入拉黑列表且不再采集`))) return;
    let ok = 0, failed = 0;
    for (const id of ids) {
      try { await api.assetDelete(tab, id, pid); ok++; } catch { failed++; }
    }
    setSel(new Set());
    setRefreshKey(k => k + 1);
    if (failed) alert(`删除完成：成功 ${ok} 条，失败 ${failed} 条`);
  };

  const columns: Record<string, string[]> = {
    ip: ['ip', 'network', 'alive', 'probe_method', 'latency_ms', 'risk_score', 'source'],
    domain: ['domain', 'cname', 'ip', 'source'],
    port: ['ip', 'port', 'protocol', 'service', 'version', 'category', 'banner'],
    web: ['url', 'ip', 'port', 'status_code', 'title', 'server', 'tech'],
    // 数字资产：字段口径对齐零零信安(0.zone) app 查询返回结构
    miniprogram: ['name', 'app_id', 'wechat_id', 'service_type', 'owner', 'icp', 'description'],
    official_account: ['name', 'wechat_id', 'fake_id', 'service_type', 'owner', 'icp', 'description'],
    app: ['name', 'platform', 'app_id', 'owner', 'icp', 'app_url', 'description'],
  };

  const doClearAssets = async () => {
    if (!(await askConfirm('确认清空全部资产？不可恢复'))) return;
    try { await api.assetsClear(tab, pid); setRefreshKey(k => k + 1); } catch (e: any) { alert(e.message); }
  };
  // 全部清空：清空全部类型资产且不进入拉黑列表——下次扫描将重新采集
  const doPurgeAll = async () => {
    if (!(await askConfirm('确认清空全部资产（IP/域名/端口/Web/URL/数字资产）？\n清空后不进入拉黑列表，下次扫描将重新采集。'))) return;
    try {
      const r = await api.purgeAssets(pid);
      alert(`已清空 ${r.deleted || 0} 条资产（未拉黑）`);
      setSel(new Set()); setRefreshKey(k => k + 1);
    } catch (e: any) { alert(e.message); }
  };
  const handleDelete = async (r: any) => {
    if (await askConfirm('确认删除该资产？')) {
      try { await api.assetDelete(tab, r.id, pid); setRefreshKey(k => k + 1); } catch (e) { /* ignore */ }
    }
  };

  return (
    <div>
      <Card title="资产范围配置（本项目，仅收录命中范围的 IP/域名）"><div className="form">
      <div className="toolbar">
        <textarea rows={3} style={{ width: 500 }} placeholder={'每行一条：IP / CIDR（192.0.2.0/24）/ 主域名（example.cn，含全部子域）。留空=不限制'} value={scopeText} onChange={(e) => setScopeText(e.target.value)} />
        <button onClick={saveScope}>保存</button>{scopeMsg && <span className="muted">{scopeMsg}</span>}</div>
      <p className="hint">配置后仅收录范围内的资产：IP/CIDR 条目只管 IP 维度（IP、端口、IP 形态 Web），主域名条目只管域名维度（域名、子域、域名形态 Web，后缀匹配含全部子域）；某维度未配置条目即该维度不限制（如只填域名时，域名解析出的 IP 正常入库）。生效入口：端口扫描、子域名爆破/证书收集、空间测绘导入、Web 资产识别与实时扫描器。保存时自动清理范围外的存量资产（IP 含端口、Web 含其 URL 与指纹）；清空即取消范围限制。数字资产（小程序/公众号/APP）按公司维度采集，不在此范围内。</p></div></Card>
      <Card title="误报资产配置（本项目，命中不入库）"><div className="form">
      <div className="toolbar">
        <textarea rows={3} style={{ width: 400 }} placeholder={'每行一条：域名根（xxx.example.cn，含全部子域）/ IP / CIDR（192.0.2.0/24）/ URL 前缀'} value={fpText} onChange={(e) => setFpText(e.target.value)} />
        <textarea rows={3} style={{ width: 250 }} placeholder={'服务器类型过滤：子串匹配 Server 头（如 nginx / Lego Server），多个用换行/逗号分隔'} value={fpSrvText} onChange={(e) => setFpSrvText(e.target.value)} />
        <textarea rows={3} style={{ width: 250 }} placeholder={'技术栈过滤：子串匹配指纹（如 安恒云 WAF），多个用换行/逗号分隔'} value={fpTechText} onChange={(e) => setFpTechText(e.target.value)} />
        <button onClick={saveFP}>保存</button>{fpMsg && <span className="muted">{fpMsg}</span>}</div>
      <p className="hint">生效范围：端口扫描发现的 IP、子域名爆破/证书收集、空间测绘导入、Web 资产识别；保存时自动清理已入库的匹配资产（IP 含端口、Web 含其 URL 与指纹）。服务器类型与技术栈均按 Server 头和识别指纹双列子串命中（如填 nginx 命中 nginx/1.22.0 或指纹 Nginx；填 DBAppWAF/2.1.1 命中任一列），两个过滤框等效，命中的 Web 资产不入库并清理存量。</p></div></Card>
      <div className="toolbar">
        {ASSET_TABS.map(([k, lbl]) => (
          <button key={k} className={tab === k ? 'active' : ''} onClick={() => { setTab(k); setPg(1); }}>{lbl}</button>
        ))}
        <input className="search" placeholder="搜索…" value={q} onChange={(e) => { setQ(e.target.value); setPg(1); }} />
        <span className="muted">共 {data.total} 条</span>
        {canWrite() && DIGITAL_KINDS.has(tab) && <button onClick={() => setDlg({ kind: tab })}>登记{label(tab)}</button>}
        {canWrite() && <button disabled={!sel.size} onClick={doBatchDelete}>删除所选（{sel.size}）</button>}
        <button style={{ marginLeft: 'auto' }} onClick={() => downloadExport(pid, ASSET_EXPORT_TYPE[tab] || tab, 'csv')}>导出 CSV</button>
        <button onClick={() => downloadExport(pid, ASSET_EXPORT_TYPE[tab] || tab, 'json')}>导出 JSON</button>
        {canWrite() && <button onClick={doClearAssets}>全部删除</button>}
        {canWrite() && <button onClick={doPurgeAll} title="清空全部类型资产且不进入拉黑列表，下次扫描将重新采集">全部清空</button>}
      </div>
      <Card>
        <Table
          cols={columns[tab]}
          rows={data.items || []}
          selectable
          selected={sel}
          onSelect={toggleSel}
          onRow={tab === 'ip' ? (r) => setDetail(r.ip) : (DIGITAL_KINDS.has(tab) ? (r) => setDDetail(r) : undefined)}
          actions={(r: any) => (<>
            {canWrite() && DIGITAL_KINDS.has(tab) && <button onClick={() => setDlg({ kind: tab, edit: r })}>编辑</button>}
            {canWrite() && <button onClick={() => handleDelete(r)}>删除</button>}
          </>)}
        />
        <Pager total={data.total || 0} page={pg} setPage={setPg} size={pSize} setSize={setPSize} />
      </Card>
      <DeletedAssetsCard pid={pid} refreshKey={refreshKey} />
      {detail && <IPDetail pid={pid} ip={detail} onClose={() => setDetail(null)} />}
      {dlg && <DigitalModal pid={pid} init={dlg} onClose={() => setDlg(null)} onSaved={() => setRefreshKey(k => k + 1)} />}
      {dDetail && <DigitalDetail r={dDetail} onClose={() => setDDetail(null)}
        onEdit={() => { setDlg({ kind: dDetail.kind, edit: dDetail }); setDDetail(null); }} />}
    </div>
  );
}

// 拉黑列表（不再采集的资产，全类型 IP/域名/端口/Web/URL/数字资产）：删除自动入列 + 手动拉黑；按条恢复采集或清空
const DEL_TYPE_LABEL: Record<string, string> = { ip: 'IP', domain: '域名', port: '端口', web: 'Web', url: 'URL',
  miniprogram: '小程序', official_account: '公众号', app: 'APP' };
const DEL_TYPE_PLACEHOLDER: Record<string, string> = {
  ip: '192.0.2.10', domain: 'bad.example.cn', port: '192.0.2.10:8080/tcp',
  web: 'https://bad.example.cn/', url: 'https://bad.example.cn/x',
  miniprogram: 'AppID / 微信号 / 名称（如 wx1234…）', official_account: '微信号 / 名称（如 gh_…）', app: '包名 / 名称（如 com.example.app）',
};
function DeletedAssetsCard({ pid, refreshKey }: { pid: number; refreshKey: number }) {
  const [rows, setRows] = useState<any[]>([]); const [total, setTotal] = useState(0);
  const [pg, setPg] = useState(1); const [pSize, setPSize] = usePageSize();
  const [nt, setNt] = useState('web'); const [nv, setNv] = useState(''); const [msg, setMsg] = useState('');
  const load = () => api.deletedWebs(pid, pg, pSize).then((d) => { setRows(d.items || []); setTotal(d.total || 0); }).catch(() => undefined);
  useEffect(() => { load(); }, [pid, pg, pSize, refreshKey]);
  const restore = async (r: any) => {
    try { await api.restoreDeletedWeb(r.id, pid); setTotal(t => t - 1); load(); } catch (e: any) { alert(e.message); }
  };
  const clearAll = async () => {
    if (!(await askConfirm('清空拉黑记录后，这些资产将允许重新采集入库。确认？'))) return;
    try { await api.clearDeletedWebs(pid); setPg(1); load(); } catch (e: any) { alert(e.message); }
  };
  const add = async () => {
    const v = nv.trim(); if (!v) return;
    try { await api.addDeletedWeb(pid, nt, v); setNv(''); setMsg('已拉黑（库内同键资产已移除，后续不再采集）'); load(); } catch (e: any) { setMsg(e.message); }
  };
  const typed = rows.map((r) => ({ ...r, asset_type: DEL_TYPE_LABEL[r.asset_type] || r.asset_type }));
  return (<Card title={`拉黑列表（${total}）· 不再采集的资产`}>
    <div className="toolbar" style={{ flexWrap: 'wrap', gap: '4px 10px' }}>
      <select value={nt} onChange={(e) => setNt(e.target.value)}>
        {Object.entries(DEL_TYPE_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
      </select>
      <input className="search" style={{ width: 260 }} placeholder={DEL_TYPE_PLACEHOLDER[nt]} value={nv}
        onChange={(e) => setNv(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') add(); }} />
      {canWrite() && <button onClick={add}>拉黑</button>}
      {msg && <span className="muted">{msg}</span>}
      {canWrite() && <button style={{ marginLeft: 'auto' }} onClick={clearAll}>清空记录（全部恢复采集）</button>}
    </div>
    <p className="hint">删除资产自动入列并跳过后续采集（删除 IP 连带其端口与 Web）；也可在此手动拉黑——库内同键资产会同步移除。恢复采集后不立即回库，由下次扫描/采集重新发现。规则级过滤（域名根/CIDR/URL 前缀）请用上方"误报资产配置"。</p>
    {typed.length > 0 && <div>
      <Table cols={['asset_type', 'asset', 'detail', 'deleted_at']} rows={typed} actions={(r: any) => (canWrite() ? <button onClick={() => restore(r)}>恢复采集</button> : null)} />
      <Pager total={total} page={pg} setPage={setPg} size={pSize} setSize={setPSize} />
    </div>}
  </Card>);
}

function IPDetail({ pid, ip, onClose }: { pid: number; ip: string; onClose: () => void }) { const [d, setD] = useState<any>(null);
  useEffect(() => { api.ipDetail(pid, ip).then(setD).catch(() => undefined); }, [pid, ip]); if (!d) return null;
  return (<div className="modal" onClick={onClose}><div className="modal-body" onClick={(e) => e.stopPropagation()}>
    <div className="modal-head"><h3>资产画像 · {ip}</h3><button onClick={onClose}>关闭</button></div><div className="profile">
      <div><b>网络：</b>{cell(d.info?.network)}　<b>存活：</b>{d.info?.alive ? '是' : '否'}　<b>评分：</b>{d.info?.risk_score || 0}/100</div>
      <h4>关联域名（{d.domains?.length || 0}）</h4><Table cols={['domain', 'cname', 'ip']} rows={d.domains || []} />
      <h4>开放端口（{d.ports?.length || 0}）</h4><Table cols={['port', 'protocol', 'service', 'version', 'category', 'banner']} rows={d.ports || []} />
      <h4>Web 资产（{d.web?.length || 0}）</h4><Table cols={['url', 'status_code', 'title', 'server', 'tech']} rows={d.web || []} />
      <h4>关联漏洞（{d.vulnerabilities?.length || 0}）</h4><Table cols={['severity', 'vuln_id', 'name', 'url', 'component', 'first_seen', 'mark']} rows={d.vulnerabilities || []} /></div></div></div>); }

// 数字资产（小程序/公众号/APP）登记/编辑弹窗：字段按类别动态显隐，口径对齐 0.zone app 查询返回。
// code/ext_info 不进表单（极少手工填写，可经 API 与详情查看），其余字段全部可编辑
const DIGITAL_FIELDS: [string, string, string[]][] = [
  // [字段名, 占位提示, 适用类别（空数组=全部类别）]
  ['name', '应用名称', []],
  ['app_id', 'AppID / 包名（如 wx1234… / com.example.app）', []],
  ['wechat_id', '微信号（gh_…，选填）', ['miniprogram', 'official_account']],
  ['fake_id', '微信 FakeID（选填）', ['miniprogram', 'official_account']],
  ['platform', '平台：安卓APK / iOS', ['app']],
  ['owner', '主体单位', []],
  ['icp', '备案号（选填）', []],
  ['service_type', '服务类型（订阅号/服务号等，选填）', ['miniprogram', 'official_account']],
  ['icon_url', '图标 URL（选填）', []],
  ['app_url', '链接（下载页/小程序/公众号页面，选填）', []],
  ['description', '简介', []],
  ['remark', '备注（选填）', []],
];
function DigitalModal({ pid, init, onClose, onSaved }: { pid: number; init: { kind: string; edit?: any }; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState<any>(init.edit && init.edit.id ? { ...init.edit } : { kind: init.kind });
  const [msg, setMsg] = useState('');
  const set = (k: string) => (e: any) => setF((p: any) => ({ ...p, [k]: e.target.value }));
  const save = async () => {
    try {
      if (f.id) await api.digitalUpdate(pid, f.id, f); else await api.digitalCreate(pid, f);
      onSaved(); onClose();
    } catch (e: any) { setMsg(e.message); }
  };
  return (<div className="modal" onClick={onClose}><div className="modal-body" onClick={(e) => e.stopPropagation()}>
    <div className="modal-head"><h3>{f.id ? '编辑' : '登记'}数字资产</h3><button onClick={onClose}>关闭</button></div>
    <div className="form">
      <div className="form-row"><label>类别</label>
        <select value={f.kind} onChange={set('kind')}>
          <option value="miniprogram">小程序</option>
          <option value="official_account">公众号</option>
          <option value="app">APP</option>
        </select></div>
      {DIGITAL_FIELDS.map(([k, ph, kinds]) => (kinds.length === 0 || kinds.includes(f.kind)) ? (
        <div className="form-row" key={k}><label>{label(k)}</label><input placeholder={ph} value={f[k] || ''} onChange={set(k)} /></div>
      ) : null)}
      {msg && <span className="err">{msg}</span>}
      <div className="toolbar"><button onClick={save}>保存</button><button onClick={onClose}>取消</button></div>
      {!f.id && <p className="hint">登记幂等：同类别下 AppID/微信号/名称（唯一标识依次取值）已存在时自动刷新该条而非重复新增。</p>}
    </div></div></div>);
}

// 数字资产详情：全字段展示（含图标与扩展信息），可跳编辑
function DigitalDetail({ r, onClose, onEdit }: { r: any; onClose: () => void; onEdit: () => void }) {
  return (<div className="modal" onClick={onClose}><div className="modal-body" onClick={(e) => e.stopPropagation()}>
    <div className="modal-head"><h3>{label(r.kind)} · {r.name}</h3>
      <div className="toolbar"><button onClick={onEdit}>编辑</button><button onClick={onClose}>关闭</button></div></div>
    <div className="profile">
      {r.icon_url && <p><img src={r.icon_url} alt="" style={{ maxHeight: 64, verticalAlign: 'middle', borderRadius: 8 }} /></p>}
      {DIGITAL_FIELDS.map(([k]) => (
        <div key={k} style={{ margin: '4px 0' }}><b>{label(k)}：</b>{cell(r[k])}</div>
      ))}
      <div style={{ margin: '4px 0' }}><b>Code：</b>{cell(r.code)}</div>
      <div style={{ margin: '4px 0' }}><b>扩展信息：</b>{cell(r.ext_info)}</div>
      <div style={{ margin: '4px 0' }}><b>发现时间：</b>{cell(fmtTime(r.first_seen))}　<b>更新时间：</b>{cell(fmtTime(r.last_updated))}　<b>来源：</b>{cell(r.source)}</div>
    </div></div></div>);
}

// 直接执行下载（此前为事件工厂函数：onClick={() => downloadExport(...)} 写法只调工厂不执行处理器，点击无反应）
function downloadExport(pid: number, type: string, format: string) {
  fetch(`/api/export?project_id=${pid}&type=${type}&format=${format}`, { headers: { Authorization: `Bearer ${getToken()}` } }).then((r) => r.blob()).then((b) => { const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = `${type}.${format}`; a.click(); }); }

const MARK_LABEL: Record<string, string> = { confirmed: '实报', false_positive: '误报', ignored: '忽略', '': '未标记' };

// AI 研判进行中指示：轮询全局研判队列（含扫描期自动研判与"全部研判"分批 drain），
// pending>0 或 drain 进行中时在"AI 全部研判"按钮左侧显示旋转圆环与待处理数，
// 全部完成（pending=0 且 drain 结束）后消失。trigger 变化时立即刷新一次。
function useAISpinning(trigger?: number) {
  const [pending, setPending] = useState<number | null>(null);
  const [draining, setDraining] = useState(false);
  const poll = () => api.aiQueueStatus().then((r) => { setPending(r.pending || 0); setDraining(!!r.draining); }).catch(() => undefined);
  useEffect(() => { poll(); }, [trigger]); // 页面加载即查一次（研判进行中刷新页面也能看到）
  useEffect(() => {
    if ((pending === null || pending <= 0) && !draining) return;
    const t = setInterval(poll, 2000);
    return () => clearInterval(t);
  }, [pending, draining]);
  const spinning = (pending ?? 0) > 0 || draining;
  const badge = spinning ? (
    <span className="ai-spin-badge" title="AI 研判进行中，完成后自动消失"><span className="ring" />AI 研判中{(pending ?? 0) > 0 ? ` ${pending}` : '…'}</span>
  ) : null;
  return { spinning, badge, pending, draining };
}
function Vulns({ pid }: { pid: number }) { const [sev, setSev] = useState(''); const [q, setQ] = useState(''); const [markFilter, setMarkFilter] = useState(''); const [data, setData] = useState<any>({ items: [] }); const [detail, setDetail] = useState<any>(null);
  const [pg, setPg] = useState(1);
  const [pSize, setPSize] = usePageSize();
  const [aiBusy, setAiBusy] = useState(0); const [aiMsg, setAiMsg] = useState('');
  const fetchPage = (page: number) => api.vulns(pid, sev, q, markFilter, pSize, (page - 1) * pSize).then((d) => {
    setData(d);
    if (!(d.items || []).length && page > 1) setPg(page - 1); // 删除后当前页为空则回退
  }).catch(() => undefined);
  const tkVulns = useTopicTick('vulns');
  useEffect(() => { fetchPage(pg); }, [pid, sev, q, markFilter, pg, pSize, tkVulns]);
  const refresh = () => fetchPage(pg);
  const doMark = async (id: number, mark: string) => { try { await api.vulnMark(id, mark); await refresh(); if (detail?.id === id) setDetail(await api.vulnDetail(id)); } catch (e: any) { alert(e.message); } };
  const [aiAllBusy, setAiAllBusy] = useState(false);
  const [aiAllTick, setAiAllTick] = useState(0);
  const aiSpin = useAISpinning(aiAllTick);
  const doAIAll = async () => {
    setAiAllBusy(true); setAiMsg('AI 批量研判中…（后台执行，完成后自动刷新）');
    try {
      const r = await api.aiAnalyzeAll(pid);
      setAiMsg(r.count > 0 ? `AI 全量研判已启动：${r.count} 个漏洞，将自动分批直至全部完成` : (r.note || '无未标记漏洞需要研判'));
      setAiAllTick((t) => t + 1); // 立即刷新队列状态点亮转圈
    } catch (e: any) { setAiMsg('AI 失败: ' + e.message); }
    finally { setAiAllBusy(false); }
  };
  const doClearAll = async () => {
    if (!(await askConfirm('确认清空全部漏洞？将删除不可恢复'))) return;
    try { const r = await api.vulnsClear(pid); setAiMsg('已清空 ' + (r.deleted || 0) + ' 条'); await refresh(); } catch (e: any) { alert(e.message); }
  };
  const doDelete = async (id: number) => {
    if (!(await askConfirm('确认删除该漏洞？删除后不可恢复'))) return;
    try { await api.vulnDelete(id); await refresh(); if (detail?.id === id) setDetail(null); } catch (e: any) { alert(e.message); }
  };
  const doAI = async (id: number) => { setAiBusy(id); setAiMsg(''); try { const v = await api.aiAnalyze(id); setAiMsg(`AI 研判: ${v.mark === 'confirmed' ? '实报' : '误报'}（${v.confidence}）${v.reasoning || ''}`); await refresh(); if (detail?.id === id) setDetail(await api.vulnDetail(id)); } catch (e: any) { setAiMsg('AI 失败: ' + e.message); } finally { setAiBusy(0); } };
  return (<div><Card title="漏洞风险"><div className="toolbar">
    {['', 'critical', 'high', 'medium', 'low', 'info'].map((s) => (<button key={s} className={sev === s ? 'active' : ''} onClick={() => { setSev(s); setPg(1); }}>{s ? label(s) : '全部'}</button>))}
    <input className="search" placeholder="搜索漏洞…" value={q} onChange={(e) => { setQ(e.target.value); setPg(1); }} />
    <select value={markFilter} onChange={(e) => { setMarkFilter(e.target.value); setPg(1); }}>
      <option value="">全部标记</option>
      <option value="unmarked">未标记</option>
      <option value="confirmed">实报</option>
      <option value="false_positive">误报</option>
    </select>
    <button onClick={() => downloadExport(pid, 'vulnerabilities', 'csv')}>导出 CSV</button>
    <button onClick={() => downloadExport(pid, 'vulnerabilities', 'json')}>导出 JSON</button>
    {canWrite() && <button style={{ marginLeft: 'auto' }} onClick={doAIAll} disabled={aiAllBusy || aiSpin.spinning}>{aiAllBusy || aiSpin.spinning ? 'AI研判中…' : '🤖 AI全部研判'}</button>}
    {aiSpin.badge}
    {canWrite() && <button onClick={doClearAll}>全部删除</button>}</div>
    <Table cols={['severity', 'vuln_id', 'name', 'ip', 'port', 'url', 'component', 'first_seen', 'mark']} rows={data.items || []}
      onRow={(r) => api.vulnDetail(r.id).then(setDetail).catch((e) => alert('漏洞详情加载失败: ' + e.message))}
      actions={(v: any) => (canWrite() ? (<span>
        <button disabled={aiBusy === v.id} onClick={() => doAI(v.id)}>{aiBusy === v.id ? 'AI…' : 'AI研判'}</button>
        {v.mark !== 'confirmed' && <button onClick={() => doMark(v.id, 'confirmed')}>实报</button>}
        {v.mark !== 'false_positive' && <button onClick={() => doMark(v.id, 'false_positive')}>误报</button>}
        {v.mark && v.mark !== '' && <button onClick={() => doMark(v.id, '')}>取消</button>}
        <button onClick={() => doDelete(v.id)}>删除</button></span>) : null)} />
      <Pager total={data.total || 0} page={pg} setPage={setPg} size={pSize} setSize={setPSize} />
      {aiMsg && <div className="ok" style={{ marginTop: 6 }}>{aiMsg}</div>}
      <div className="muted" style={{ marginTop: 6 }}>点击行查看详情；右侧标记或 AI 研判</div></Card>
    {detail && (<div className="modal" onClick={() => setDetail(null)}><div className="modal-body" onClick={(e) => e.stopPropagation()}>
      <div className="modal-head"><h3>{detail.vuln_id} · {detail.name}</h3><button onClick={() => setDetail(null)}>关闭</button></div>
      <div className="profile"><div><b>等级：</b><SevTag sev={detail.severity} />　<b>资产：</b>{detail.ip}{detail.port ? ':' + detail.port : ''}　<b>URL：</b>{detail.url || '-'}
        {'　'}<b>发现时间：</b>{fmtTime(detail.first_seen) || '-'}　<b>标记：</b>{MARK_LABEL[detail.mark || ''] || '未标记'}</div>
        {detail.description && <div><b>描述：</b>{detail.description}</div>}
        {detail.evidence && <div><b>判定：</b>{detail.evidence}</div>}
        {detail.solution && <div><b>修复：</b>{detail.solution}</div>}
        {canWrite() && <div style={{ marginTop: 8 }}>
          {detail.mark !== 'confirmed' && <button onClick={() => doMark(detail.id, 'confirmed')}>标记实报</button>}
          {detail.mark !== 'false_positive' && <button onClick={() => doMark(detail.id, 'false_positive')}>标记误报</button>}
          {detail.mark && <button onClick={() => doMark(detail.id, '')}>取消</button>}
          <button disabled={aiBusy === detail.id} onClick={() => doAI(detail.id)}>{aiBusy === detail.id ? 'AI 分析中…' : '🤖 AI 研判'}</button>
          <button onClick={() => doDelete(detail.id)}>删除漏洞</button></div>}
        {aiMsg && <div className="ok" style={{ marginTop: 4 }}>{aiMsg}</div>}
        {(detail.ai_mark || detail.ai_reasoning) ? (<>
          <h4>AI 研判结果</h4>
          <div><b>结论：</b>{MARK_LABEL[detail.ai_mark] || detail.ai_mark}　{detail.ai_confidence && <><b>置信度：</b>{detail.ai_confidence}</>}</div>
          {detail.ai_reasoning && <pre className="logs" style={{ marginTop: 6 }}>{detail.ai_reasoning}</pre>}
        </>) : (<div className="muted" style={{ marginTop: 8 }}>AI 研判结果：尚未研判，点上方「🤖 AI 研判」生成。</div>)}
        <h4>请求报文</h4><pre className="logs">{detail.request || '（无）'}</pre>
        <h4>响应报文</h4><pre className="logs">{detail.response || '（无）'}</pre></div></div></div>)}</div>); }

function Tasks({ pid }: { pid: number }) { const [data, setData] = useState<any>({ items: [] }); const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState<any>({ name: '', targets: '', mode: 'custom', ports: '', concurrency: 8, timeout_sec: 5, priority: 5, scan_interval: '', phases: ['collect', 'portscan', 'vulnscan'], subdomain_brute: true, weakness_types: ['darklink', 'brokenlink', 'sensword', 'wih'] });
  // 端口选项（勾选端口模式时展示对应端口内容）
  const [portOpts, setPortOpts] = useState<any>(null);
  useEffect(() => { if (showCreate) api.portOptions().then(setPortOpts).catch(() => undefined); }, [showCreate]);
  const [editId, setEditId] = useState<number | null>(null); // 非 null 时表单为编辑模式
  const [logs, setLogs] = useState<any[] | null>(null);
  const [logTaskId, setLogTaskId] = useState<number>(0); // 日志弹窗开关：>0 打开，关闭时清零（否则轮询会把弹窗填回来）
  const refresh = () => api.tasks(pid).then(setData).catch(() => undefined);
  const tkTasks = useTopicTick('tasks');
  useEffect(() => { refresh(); const t = setInterval(refresh, 30000); return () => clearInterval(t); }, [pid, tkTasks]);
  useEffect(() => {
    if (!logTaskId) return;
    let alive = true; // 关闭后丢弃在途响应，防止 setLogs 把弹窗重新顶出来
    const tick = () => api.taskLogs(logTaskId).then((l: any[]) => { if (alive) setLogs(l); }).catch(() => undefined);
    tick();
    const t = setInterval(tick, 2000);
    return () => { alive = false; clearInterval(t); };
  }, [logTaskId]);
  const closeLogs = () => { setLogTaskId(0); setLogs(null); };
  const resetForm = () => { setEditId(null); setForm({ name: '', targets: '', mode: 'custom', ports: '', concurrency: 8, timeout_sec: 5, priority: 5, scan_interval: '', phases: ['collect', 'portscan', 'vulnscan'], subdomain_brute: true, weakness_types: ['darklink', 'brokenlink', 'sensword', 'wih'] }); };
  const submit = async (e: React.FormEvent) => { e.preventDefault();
    if (!(form.phases || []).length) { alert('请至少勾选一项执行内容（全部取消会退化为全量扫描语义）'); return; }
    try {
      const wts = (form.phases || []).includes('weakness') ? (form.weakness_types || []).filter((x: string) => ['darklink', 'brokenlink', 'sensword', 'wih'].includes(x)) : [];
      const payload = { ...form, phases: (form.phases || []).join(','), weakness_types: wts.length && wts.length < 4 ? wts.join(',') : '', mode: 'custom' };
      if (editId) { await api.updateTask(editId, payload); } else { await api.createTask({ ...payload, project_id: pid, target_type: 'ip' }); }
      setShowCreate(false); resetForm(); refresh(); } catch (ex: any) { alert(ex.message); } };
  const PHASE_LABEL: Record<string, string> = { collect: '资产收集', portscan: '端口扫描', vulnscan: '漏洞扫描', weakness: '弱点检测', alive: 'Web资产存活检测', codeleak: '代码/文档泄露', panleak: '网盘泄露检测' };
  const WEAK_TYPE_LABEL: Record<string, string> = { darklink: '暗链', brokenlink: '坏链', sensword: '敏感字', wih: '敏感信息' };
  const legacyPhases = (m: string) => (m === 'quick' ? ['collect', 'portscan', 'alive'] : ['collect', 'portscan', 'vulnscan', 'weakness']);
  // 编辑回填：表格行的 scan_interval 是显示值（一次性任务为 '-'），归一后才可靠——
  // 仅接受合法周期（8h/24h/1w/Nh），其余一律视为一次性，否则表单误显"自定义"且保存会污染周期
  const startEdit = (t: any) => { const raw = t.scan_interval || '';
    const si = raw === '8h' || raw === '24h' || raw === '1w' || /^\d{1,4}h$/.test(raw) ? raw : '';
    setEditId(t.id); setForm({ name: t.name || '', targets: t.targets || '', mode: t.mode || 'custom', ports: t.ports || '', concurrency: t.concurrency || 8, timeout_sec: t.timeout_sec || 5, priority: t.priority || 5, scan_interval: si, phases: t.phases ? t.phases.split(',').filter(Boolean) : legacyPhases(t.mode || 'standard'), subdomain_brute: t.phases ? !!t.subdomain_brute : true, weakness_types: t.weakness_types ? t.weakness_types.split(',').filter(Boolean) : ['darklink', 'brokenlink', 'sensword', 'wih'] }); setShowCreate(true); };
  return (<div><div className="toolbar"><span className="muted">每 4 秒刷新</span>{canWrite() && <button onClick={() => { if (editId) resetForm(); setShowCreate(!showCreate); }}>+ 创建任务</button>}</div>
    {showCreate && (<Card title={editId ? '编辑任务 #' + editId : '创建扫描任务'}><form className="form" onSubmit={submit}>
      <input placeholder="任务名称" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
      <textarea placeholder="目标（IP / CIDR / 域名 / URL / 公司名称，支持混合多行输入）" value={form.targets} onChange={(e) => setForm({ ...form, targets: e.target.value })} required rows={3} />
      <div className="form-row">
        <label>执行内容
          <span style={{ display: 'flex', gap: 14, flexWrap: 'wrap', paddingTop: 4 }}>
            {(['collect', 'vulnscan', 'weakness', 'alive', 'codeleak', 'panleak'] as string[]).map((ph) => (
              <label key={ph} className="inline">
                <input type="checkbox" checked={(form.phases || []).includes(ph)}
                  onChange={(e) => {
                    let ps = e.target.checked ? [...(form.phases || []), ph] : (form.phases || []).filter((x: string) => x !== ph);
                    if (ph === 'collect' && !e.target.checked) { ps = ps.filter((x: string) => x !== 'portscan'); } // 联动：取消资产收集同时取消端口扫描
                    setForm({ ...form, phases: ps });
                  }} />
                {PHASE_LABEL[ph]}
              </label>
            ))}
          </span></label>
      </div>
      {(form.phases || []).includes('collect') && (<div className="form-row" style={{ paddingLeft: 12 }}>
        <label className="inline"><input type="checkbox" checked={!!form.subdomain_brute} onChange={(e) => setForm({ ...form, subdomain_brute: e.target.checked })} />子域名爆破</label>
        <label className="inline"><input type="checkbox" checked={(form.phases || []).includes('portscan')}
          onChange={(e) => setForm({ ...form, phases: e.target.checked ? [...(form.phases || []), 'portscan'] : (form.phases || []).filter((x: string) => x !== 'portscan') })} />端口扫描</label>
        {(form.phases || []).includes('portscan') && (<>
          <label className="inline" title="内置 687 个常见/高风险端口">
            <input type="checkbox" checked={(form.ports || '') === ''}
              onChange={(e) => setForm({ ...form, ports: e.target.checked ? '' : 'full' })} />默认端口（687 个）</label>
          <label className="inline" title="1-65535 全端口扫描（耗时较长）">
            <input type="checkbox" checked={(form.ports || '') === 'full'}
              onChange={(e) => setForm({ ...form, ports: e.target.checked ? 'full' : '' })} />全端口（1-65535）</label>
          <label className="inline" title="使用系统设置→自定义端口范围 中配置的端口">
            <input type="checkbox" checked={(form.ports || '') === 'custom'}
              onChange={(e) => setForm({ ...form, ports: e.target.checked ? 'custom' : '' })} />自定义端口（系统设置中配置）</label>
        </>)}
        {(form.phases || []).includes('portscan') && (<div style={{ flexBasis: '100%', marginTop: 4 }}>
          <span className="muted" style={{ wordBreak: 'break-all', display: 'block', maxHeight: 76, overflowY: 'auto' }}>
            {form.ports === 'full'
              ? `当前选择：全端口 1-65535（${(portOpts?.full_count || 65535)} 个，扫描耗时较长）`
              : form.ports === 'custom'
                ? `当前选择：自定义端口 ${portOpts?.custom_count ?? ''} 个${portOpts?.custom_is_default ? '（内置默认）' : '（已在系统设置保存）'} — ${portOpts?.custom_effective || ''}`
                : `当前选择：默认端口 ${portOpts?.default_count ?? ''} 个 — ${(portOpts?.default_ports || []).join(',')}`}
          </span>
        </div>)}
      </div>)}
      {(form.phases || []).some((x: string) => x === 'codeleak' || x === 'panleak') && (<div className="form-row" style={{ paddingLeft: 12 }}>
        <span className="muted">泄露/移动资产发现以任务目标为检索词（公司名→关联公司/关键词检索，域名→根域名检索）：代码/文档与网盘结果入弱点库，公众号/小程序/APP 自动入数字资产库（需系统设置配置 0.zone Key）</span>
      </div>)}
      {(form.phases || []).includes('weakness') && (<div className="form-row" style={{ paddingLeft: 12 }}>
        {(['darklink', 'brokenlink', 'sensword', 'wih'] as string[]).map((wt) => (
          <label key={wt} className="inline">
            <input type="checkbox" title="弱点检测子项（不勾选即跳过该类检测）" checked={(form.weakness_types || []).includes(wt)}
              onChange={(e) => {
                let wts = e.target.checked ? [...(form.weakness_types || []), wt] : (form.weakness_types || []).filter((x: string) => x !== wt);
                if (!wts.length) { wts = ['darklink', 'brokenlink', 'sensword', 'wih']; } // 至少保留一项：全不选等同全选
                setForm({ ...form, weakness_types: wts });
              }} />
            {WEAK_TYPE_LABEL[wt]}
          </label>
        ))}
      </div>)}
      <div className="form-row">
        <label>并发<NumInput value={form.concurrency} min={1} onChange={(v) => setForm({ ...form, concurrency: v })} /></label>
        <label>超时(秒)<NumInput value={form.timeout_sec} min={1} onChange={(v) => setForm({ ...form, timeout_sec: v })} /></label>
        <label>扫描周期（对任务全部执行内容生效）<select value={['','8h','24h','1w'].includes(form.scan_interval) ? form.scan_interval : 'custom'} onChange={(e) => setForm({ ...form, scan_interval: e.target.value === 'custom' ? '1h' : e.target.value })}>
          <option value="">一次性</option><option value="8h">8小时</option><option value="24h">24小时</option><option value="1w">每周</option><option value="custom">自定义</option></select></label>
        {!['','8h','24h','1w'].includes(form.scan_interval) && (<label>小时<NumInput width={70} value={parseInt(form.scan_interval) || 1} min={1} max={8760} onChange={(v) => setForm({ ...form, scan_interval: v + 'h' })} /></label>)}
      </div><button type="submit">{editId ? '保存修改' : '提交'}</button>{editId && <button type="button" onClick={() => { setShowCreate(false); resetForm(); }}>取消编辑</button>}</form></Card>)}
    <Card><Table cols={['id', 'name', 'mode', 'scan_interval', 'status', 'progress', 'created_at']}
      rows={(data.items || []).map((t: any) => ({ ...t, mode: t.phases ? (t.phases.split(',').filter(Boolean).map((x: string) => x === 'weakness' && t.weakness_types ? ('弱点检测[' + t.weakness_types.split(',').filter(Boolean).map((w: string) => WEAK_TYPE_LABEL[w] || w).join('/') + ']') : (PHASE_LABEL[x] || x)).join('+')) : t.mode, scan_interval: t.scan_interval || '-' }))}
      actions={(t: any) => (<span>
        {canWrite() && t.status === 'running' && <button onClick={() => api.taskAction(t.id, 'pause').then(refresh)}>暂停</button>}
        {canWrite() && t.status === 'paused' && <button onClick={() => api.taskAction(t.id, 'resume').then(refresh)}>恢复</button>}
        {canWrite() && (t.status === 'running' || t.status === 'pending' || t.status === 'paused') && <button onClick={() => api.taskAction(t.id, 'cancel').then(refresh)}>终止</button>}
        {canWrite() && ['done', 'failed', 'canceled'].includes(t.status) && <button onClick={() => api.taskRun(t.id).then(refresh).catch((e: any) => alert(e.message))}>重启</button>}
        {canWrite() && ['done', 'failed', 'canceled'].includes(t.status) && <button onClick={() => startEdit(t)}>编辑</button>}
        <button onClick={() => setLogTaskId(t.id)}>日志</button>
        {canWrite() && <button onClick={async () => { if (await askConfirm("删除任务 #" + t.id + "？")) api.taskDelete(t.id).then(refresh); }}>删除</button>}</span>)} /></Card>
    {logTaskId > 0 && logs && (<div className="modal" onClick={closeLogs}><div className="modal-body" onClick={(e) => e.stopPropagation()}>
      <div className="modal-head"><h3>日志</h3><button onClick={closeLogs}>关闭</button></div>
      <pre className="logs">{logs.map((l: any) => `[${fmtTime(l.created_at)}] ${l.message}`).join('\n')}</pre></div></div>)}</div>); }

const INTERVAL_LABEL: Record<string, string> = { '8h': '每 8 小时', '24h': '每 24 小时', '1w': '每周' };
function intervalLabel(iv: string) { return INTERVAL_LABEL[iv] || ('每 ' + iv.replace('h', '') + ' 小时'); }
function Monitor({ pid }: { pid: number }) { const [data, setData] = useState<any>({ items: [], total: 0 });
  const refresh = () => api.monitorTasks(pid).then(setData).catch(() => undefined);
  const tkTasks = useTopicTick('tasks');
  useEffect(() => { refresh(); const t = setInterval(refresh, 30000); return () => clearInterval(t); }, [pid, tkTasks]);
  return (<div><div className="toolbar"><span className="muted">周期任务到期自动执行</span><span className="muted">共 {data.total} 个</span></div>
    <Card><Table cols={['id', 'name', 'targets', 'mode', 'scan_interval', 'status', 'progress', 'ended_at', 'next_run']}
      rows={(data.items || []).map((t: any) => ({ ...t, scan_interval: intervalLabel(t.scan_interval), ended_at: (t.ended_at || '-').toString().slice(0, 19).replace('T', ' '), next_run: t.next_run || (t.status === 'running' ? '执行中' : '-') }))}
      actions={(t: any) => (<span>{canWrite() && <button onClick={() => api.taskRun(t.id).then(refresh)}>立即执行</button>}
        {canWrite() && <button onClick={async () => { if (await askConfirm("删除 #" + t.id + "？")) api.taskDelete(t.id).then(refresh); }}>删除</button>}</span>)} /></Card></div>); }

// 泄露检测（0.zone 代码/文档检索 query_type=code）：语法查询预览 → 勾选入库为 type=codeleak 弱点，
// 复用弱点体系的标记（实报/误报）/AI 研判/导出/UNIQUE 去重；Key 在 系统设置→空间测绘→0.zone 配置
// 报告管理：项目级检测报告导出（Excel 每类检测一个 Sheet / Word 按测绘报告模板渲染）
function ReportsPanel({ pid }: { pid: number }) {
  const [stats, setStats] = useState<any>(null);
  const [busy, setBusy] = useState('');
  const [msg, setMsg] = useState('');
  const tkAll = useTopicTick('tasks') + useTopicTick('weaknesses');
  useEffect(() => { api.stats(pid).then(setStats).catch(() => undefined); }, [pid, tkAll]);
  const download = async (format: string) => {
    setBusy(format); setMsg('');
    try {
      const res = await fetch(`/api/report/export?project_id=${pid}&format=${format}`, { headers: { Authorization: `Bearer ${getToken()}` } });
      if (!res.ok) {
        const j = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
        throw new Error(j.error || `HTTP ${res.status}`);
      }
      // 文件名以服务端为准（项目名称_互联网暴露面报告_日期），解析 RFC 5987 filename*
      let fname = `互联网暴露面报告.${format}`;
      const cd = res.headers.get('Content-Disposition') || '';
      const m = cd.match(/filename\*=UTF-8''([^;]+)/i);
      if (m) { try { fname = decodeURIComponent(m[1]); } catch { /* 保留兜底名 */ } }
      const b = await res.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(b);
      a.download = fname;
      a.click();
      setMsg(`已生成并开始下载：${fname}`);
    } catch (e: any) { setMsg('导出失败：' + e.message); } finally { setBusy(''); }
  };
  const sev = (stats?.vuln_by_severity || {});
  const wk = (stats?.weakness_by_type || {});
  const chip = (label: string, n: any) => (<span className="pill" key={label} style={{ padding: '4px 10px' }}>{label} <b>{n ?? 0}</b></span>);
  return (<div>
    <Card title="项目报告概览">
      <div className="toolbar" style={{ flexWrap: 'wrap', gap: '6px 8px' }}>
        {chip('IP 资产', stats?.ips)}{chip('域名', stats?.domains)}{chip('端口', stats?.ports)}
        {chip('Web 资产', stats?.web)}{chip('URL', stats?.urls)}{chip('数字资产', stats?.digitals)}
        {chip('漏洞', stats?.vulns)}{chip('· 严重', sev.critical)}{chip('· 高危', sev.high)}{chip('· 中危', sev.medium)}{chip('· 低危', sev.low)}
        {chip('暗链', wk.darklink)}{chip('坏链', wk.brokenlink)}{chip('敏感字', wk.sensword)}{chip('敏感信息', wk.wih)}
        {chip('代码泄露', wk.codeleak)}{chip('网盘泄露', wk.panleak)}
      </div>
      <p className="hint">报告按项目当前库内数据生成：Word 中单位名称取项目名；测试人员/授权范围/反代网关/邮件DNS 等模板章节保留样例，导出后可人工补充；Word 打开时会自动刷新目录页码。</p>
    </Card>
    <Card title="报告导出">
      <div className="toolbar">
        <button disabled={!!busy} onClick={() => download('xlsx')}>{busy === 'xlsx' ? '生成中…' : '导出 Excel 报告'}</button>
        <span className="muted">14 个 Sheet：概览 + 资产六类 + 漏洞 + 弱点六类（每类检测内容一个 Sheet）</span>
      </div>
      <div className="toolbar" style={{ marginTop: 8 }}>
        <button disabled={!!busy} onClick={() => download('docx')}>{busy === 'docx' ? '生成中…' : '导出 Word 报告'}</button>
        <span className="muted">按《互联网资产测绘报告》模板输出（资产测绘详情 / 数据泄露风险 / 漏洞清单等章节自动填充）</span>
        {msg && <span className={msg.startsWith('导出失败') ? 'err' : 'ok'}>{msg}</span>}
      </div>
    </Card>
  </div>);
}

// 泄露检测：代码/文档（0.zone）与网盘（盘他）两个子页签，经 #leaks / #pan 菜单直达对应页签
function LeakPanel({ pid, initTab }: { pid: number; initTab?: 'code' | 'pan' }) {
  const [tab] = useState<'code' | 'pan'>(initTab || 'code'); // 页签由入口菜单决定：#leaks=code / #pan=pan，页内不切换
  const wtype = tab === 'pan' ? 'panleak' : 'codeleak';
  const [expr, setExpr] = useState('');
  const [busy, setBusy] = useState(false);
  const [qMsg, setQMsg] = useState<any>(null);
  const [items, setItems] = useState<any[]>([]);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [impMsg, setImpMsg] = useState('');
  // 网盘检索筛选（盘他 panothers.com，取值与后端枚举一致）
  const [pf, setPf] = useState({ server: 'all', category: 'all', time: 'all', filter: 'exact', sort: 'auto', page: 1 });
  const [codePage, setCodePage] = useState(1); // 0.zone 代码检索页码（每页 100 条，total 决定总页数）
  const [rows, setRows] = useState<any[]>([]); const [total, setTotal] = useState(0);
  const [pg, setPg] = useState(1); const [pSize, setPSize] = usePageSize();
  const [markF, setMarkF] = useState('');
  const [lq, setLq] = useState(''); // 已入库列表检索（同弱点管理：站点/链接/标签/详情/命中内容）
  const [detail, setDetail] = useState<any>(null);
  const [aiBusy, setAiBusy] = useState(0); const [aiAllBusy, setAiAllBusy] = useState(false);
  const [aiAllTick, setAiAllTick] = useState(0);
  const tkW = useTopicTick('weaknesses');
  const aiSpin = useAISpinning(aiAllTick + tkW);
  // 检索防抖（照弱点管理：输入停顿 300ms 再拉取）
  useEffect(() => { const t = setTimeout(() => { api.weaknesses(pid, pg, pSize, lq, wtype, markF).then((d) => { setRows(d.items || []); setTotal(d.total || 0); if (!(d.items || []).length && pg > 1) setPg(pg - 1); }).catch(() => undefined); }, lq ? 300 : 0); return () => clearTimeout(t); }, [pid, pg, pSize, markF, lq, tkW, tab]);
  useEffect(() => { setPg(1); }, [markF, tab]);
  // 操作后即时刷新（带当前检索词，与列表口径一致）
  const load = () => api.weaknesses(pid, pg, pSize, lq, wtype, markF).then((d) => { setRows(d.items || []); setTotal(d.total || 0); }).catch(() => undefined);
  // 已入库记录批量选择删除（recSel 与检索预览区的 sel 相互独立；换页/换页签/检索词变化自动清空）
  const [recSel, setRecSel] = useState<Set<any>>(new Set());
  useEffect(() => { setRecSel(new Set()); }, [pid, tab, lq, pg, pSize, markF]);
  const toggleRec = (id: any, on: boolean) => setRecSel((prev) => { const n = new Set(prev); if (on) n.add(id); else n.delete(id); return n; });
  const doBatchDelete = async () => {
    const ids = [...recSel];
    if (!ids.length) return;
    if (!(await askConfirm(`确认删除所选 ${ids.length} 条${tab === 'pan' ? '网盘' : ''}泄露记录？不可恢复`))) return;
    let ok = 0, failed = 0;
    for (const id of ids) {
      try { await api.weaknessDelete(id); ok++; } catch { failed++; }
    }
    setRecSel(new Set());
    load();
    if (failed) alert(`删除完成：成功 ${ok} 条，失败 ${failed} 条`);
  };
  const doAIAll = async () => { setAiAllBusy(true); setImpMsg(''); try { const r = await api.weaknessAIAll(pid, wtype); setImpMsg(r.count > 0 ? `AI 全量研判已启动：${r.count} 条${tab === 'pan' ? '网盘' : '泄露'}记录，自动分批直至完成` : (r.note || '无未标记记录需要研判')); setAiAllTick((t) => t + 1); } catch (e: any) { setImpMsg('AI 失败: ' + e.message); } finally { setAiAllBusy(false); } };
  // doQuery 检索执行（code 页签带页码、pan 页签带筛选/页码；翻页按钮直接触发查询，
  // 不经表单 submit——避免 setState 与 submit 在同一事件里批处理读旧值）
  const doQuery = async (o?: { codePage?: number; pfPage?: number }) => {
    if (!expr.trim()) return;
    setBusy(true); setQMsg(null); setItems([]); setSel(new Set()); setImpMsg('');
    try {
      if (tab === 'pan') { const r = await api.panQuery({ keyword: expr.trim(), ...(o?.pfPage != null ? { ...pf, page: o.pfPage } : pf) }); setItems(r.items || []); setQMsg(r); }
      else { const r = await api.leakQuery(expr.trim(), o?.codePage ?? codePage); setItems(r.items || []); setQMsg(r); }
    } catch (ex: any) { setQMsg({ error: ex.message }); } finally { setBusy(false); }
  };
  const run = (e: React.FormEvent) => { e.preventDefault(); if (tab === 'code') { setCodePage(1); } doQuery(tab === 'code' ? { codePage: 1 } : undefined); };
  const toggle = (u: string) => { const n = new Set(sel); if (n.has(u)) { n.delete(u); } else { n.add(u); } setSel(n); };
  const doImport = async () => {
    const keyOf = (x: any) => (tab === 'pan' ? x.detail_url : x.url);
    const picked = items.filter((x: any) => sel.has(keyOf(x)));
    if (!picked.length) return;
    try {
      const r = tab === 'pan' ? await api.panImport(pid, picked) : await api.leakImport(pid, picked);
      setImpMsg(`已入库 ${r.imported} 条（新增 ${r.new}），已入库列表见下方`); setSel(new Set());
    } catch (ex: any) { setImpMsg(ex.message); }
  };
  const doMark = async (id: number, mark: string) => { try { await api.weaknessMark(id, mark); load(); } catch (e: any) { alert(e.message); } };
  const doAI = async (id: number) => { setAiBusy(id); try { await api.weaknessAI(id); load(); } catch (e: any) { alert(e.message); } finally { setAiBusy(0); } };
  const doClear = async () => { if (await askConfirm(`确认清空全部 ${total} 条已入库${tab === 'pan' ? '网盘' : ''}泄露记录？`)) { try { const r = await api.weaknessClear(pid, wtype); setImpMsg(`已清空 ${r.deleted ?? '-'} 条`); setPg(1); load(); } catch (e: any) { alert(e.message); } } };
  // 补全已入库网盘记录的真实分享地址（需系统设置配置盘他账号；单次上限保护站内积分）
  const doResolveReal = async () => {
    if (!(await askConfirm('将向盘他逐条解析已入库网盘记录的真实分享地址（每条消耗站内积分，单次最多 30 条）。继续？'))) return;
    try { const r = await api.panResolve(pid); setImpMsg(r.note || `已解析 ${r.resolved} 条`); load(); } catch (e: any) { setImpMsg(e.message); }
  };
  const exportLeak = (format: string) => { fetch(`/api/export?project_id=${pid}&type=weaknesses&wk=${wtype}&format=${format}`, { headers: { Authorization: `Bearer ${getToken()}` } }).then((r) => r.blob()).then((b) => { const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = `${wtype}.${format}`; a.click(); }); };
  return (<div>
    {/* 页签由导航菜单决定（#leaks=代码/文档泄露 / #pan=网盘检测），页内不再提供互相切换 */}
    {tab === 'code' && (<Card title="泄露检测查询（0.zone 代码/文档检索）"><form className="form" onSubmit={run}>
      <div className="toolbar">
        <input className="search" style={{ width: 460 }} placeholder="查询语句：password / tags=配置文件 / related_company==公司名" value={expr} onChange={(e) => setExpr(e.target.value)} required />
        {canWrite() && <button type="submit" disabled={busy}>{busy ? '检索中…' : '检索泄露'}</button>}
        <span className="muted">支持 0.zone 代码检索语法（如 code_detail==jdbc:mysql&&suffix=properties）；Key 在 系统设置→空间测绘→0.zone 配置，代码检索需账户开通权限</span></div>
      {qMsg?.error && <div className="err">{qMsg.error}</div>}
      {qMsg && !qMsg.error && <div className="ok">命中 {qMsg.total} 条，当前预览 {qMsg.count || (qMsg.items || []).length} 条（仅预览不入库，勾选后入库）{qMsg.fallback ? `；${qMsg.fallback}` : ''}</div>}
      {tab === 'code' && qMsg && !qMsg.error && (qMsg.total || 0) > 0 && (<div className="toolbar" style={{ marginTop: 4 }}>
        <button type="button" disabled={codePage <= 1 || busy} onClick={() => { const p = codePage - 1; setCodePage(p); doQuery({ codePage: p }); }}>‹ 上一页</button>
        <span className="muted">第 {codePage} 页 / 共 {Math.ceil((qMsg.total || 0) / 100)} 页（每页 100 条）</span>
        <button type="button" disabled={codePage >= Math.ceil((qMsg.total || 0) / 100) || busy} onClick={() => { const p = codePage + 1; setCodePage(p); doQuery({ codePage: p }); }}>下一页 ›</button>
      </div>)}
      {tab === 'code' && items.length > 0 && (<div>
        <div className="toolbar" style={{ marginTop: 6 }}>
          {canWrite() && <><label className="inline"><input type="checkbox" checked={sel.size === items.length} onChange={(e) => setSel(e.target.checked ? new Set(items.map((x: any) => x.url)) : new Set())} />全选（{sel.size}/{items.length}）</label>
          <button type="button" disabled={!sel.size} onClick={doImport}>入库所选为泄露弱点</button></>}
          {impMsg && <span className="ok">{impMsg}</span>}</div>
        <div style={{ maxHeight: 300, overflowY: 'auto', marginTop: 4 }}><table className="tbl"><thead><tr>
          <th style={{ width: 30 }}></th><th>名称</th><th>来源</th><th>风险分</th><th>后缀</th><th>URL</th><th>原文摘要</th></tr></thead>
          <tbody>{items.map((x: any) => (<tr key={x.url + '|' + x.id}>
            <td><input type="checkbox" checked={sel.has(x.url)} onChange={() => toggle(x.url)} /></td>
            <td style={{ wordBreak: 'break-all' }}>{x.name}</td>
            <td>{x.source}</td>
            <td>{x.score}</td>
            <td>{x.file_extension}</td>
            <td className="ell" style={{ maxWidth: 220 }} title={x.url}>{x.url}</td>
            <td className="ell" style={{ maxWidth: 260 }} title={x.code_detail}>{x.code_detail}</td>
          </tr>))}</tbody></table></div>
      </div>)}
    </form></Card>)}
    {tab === 'pan' && (<Card title="网盘泄露检测查询（盘他 panothers.com）"><form className="form" onSubmit={run}>
      <div className="toolbar">
        <input className="search" style={{ width: 300 }} placeholder="关键词（如公司名 / 项目代号）" value={expr} onChange={(e) => setExpr(e.target.value)} required />
        <select value={pf.server} onChange={(e) => setPf({ ...pf, server: e.target.value, page: 1 })}>
          <option value="all">全部网盘</option><option value="baidu">百度网盘</option><option value="lanzou">蓝奏云盘</option>
          <option value="ali">阿里云盘</option><option value="quark">夸克网盘</option><option value="tianyi">天翼网盘</option><option value="xunlei">迅雷网盘</option></select>
        <select value={pf.category} onChange={(e) => setPf({ ...pf, category: e.target.value, page: 1 })}>
          <option value="all">全部类型</option><option value="doc">文档</option><option value="package">压缩包</option><option value="software">软件</option>
          <option value="video">视频</option><option value="audio">音频</option><option value="picture">图片</option><option value="torrent">种子</option><option value="folder">文件夹</option></select>
        <select value={pf.time} onChange={(e) => setPf({ ...pf, time: e.target.value, page: 1 })}>
          <option value="all">全部时间</option><option value="week">一周内</option><option value="month">一月内</option>
          <option value="season">三月内</option><option value="year">一年内</option><option value="tyear">三年内</option></select>
        <select value={pf.filter} onChange={(e) => setPf({ ...pf, filter: e.target.value })}>
          <option value="exact">精确</option><option value="fuzzy">模糊</option></select>
        <select value={pf.sort} onChange={(e) => setPf({ ...pf, sort: e.target.value })}>
          <option value="auto">默认排序</option><option value="asc">时间正序</option><option value="desc">时间倒序</option></select>
        {canWrite() && <button type="submit" disabled={busy}>{busy ? '检索中…' : '检索网盘'}</button>}</div>
      {qMsg?.error && <div className="err">{qMsg.error}</div>}
      {qMsg && !qMsg.error && <div className="ok">共 {qMsg.total} 条，第 {qMsg.page || pf.page} 页 / 每页 10 条（仅预览不入库，勾选后入库）</div>}
      {items.length > 0 && (<div>
        <div className="toolbar" style={{ marginTop: 6 }}>
          <button type="button" disabled={pf.page <= 1 || busy} onClick={() => { const p = pf.page - 1; setPf({ ...pf, page: p }); doQuery({ pfPage: p }); }}>‹ 上一页</button>
          <span className="muted">第 {pf.page} 页</span>
          <button type="button" disabled={items.length < 10 || busy} onClick={() => { const p = pf.page + 1; setPf({ ...pf, page: p }); doQuery({ pfPage: p }); }}>下一页 ›</button>
          {canWrite() && <><label className="inline"><input type="checkbox" checked={sel.size === items.length} onChange={(e) => setSel(e.target.checked ? new Set(items.map((x: any) => x.detail_url)) : new Set())} />全选（{sel.size}/{items.length}）</label>
          <button type="button" disabled={!sel.size} onClick={doImport}>入库所选为网盘泄露弱点</button></>}
          {impMsg && <span className="ok">{impMsg}</span>}</div>
        <div style={{ maxHeight: 320, overflowY: 'auto', marginTop: 4 }}><table className="tbl"><thead><tr>
          <th style={{ width: 30 }}></th><th>标题</th><th>网盘</th><th>类型</th><th>大小</th><th>分享时间</th><th>文件列表</th><th>详情</th></tr></thead>
          <tbody>{items.map((x: any, i: number) => (<tr key={x.detail_url + '|' + i}>
            <td><input type="checkbox" checked={sel.has(x.detail_url)} onChange={() => toggle(x.detail_url)} /></td>
            <td style={{ wordBreak: 'break-all', maxWidth: 220 }} title={x.title}>{x.title}</td>
            <td>{x.netdisk}</td>
            <td>{x.category}</td>
            <td>{x.size}</td>
            <td>{x.share_time}</td>
            <td className="ell" style={{ maxWidth: 240 }} title={(x.file_list || []).join('\n')}>{(x.file_list || []).join(' / ')}</td>
            <td className="ell" style={{ maxWidth: 160 }}><a href={x.detail_url} target="_blank" rel="noreferrer">查看</a></td>
          </tr>))}</tbody></table></div>
      </div>)}
      <p className="hint">URL 取值规则：未配置盘他认证头（系统设置→空间测绘→网盘检测）时保存盘他详情页地址；配置认证头后入库自动解析并保存真实网盘分享地址（每条消耗站内积分，失败时保底详情页地址）。存量记录可用「补全真实地址」回填。</p>
    </form></Card>)}
    <Card title={`已入库${tab === 'pan' ? '网盘' : ''}泄露记录（${total}）`}>
      <div className="toolbar">
        <input className="search" placeholder={tab === 'pan' ? '搜索 资源名/网盘/链接/详情…' : '搜索 标题/来源/链接/标签/详情…'} value={lq} onChange={(e) => { setLq(e.target.value); setPg(1); }} />
        <select value={markF} onChange={(e) => setMarkF(e.target.value)}>
          <option value="">全部标记</option><option value="unmarked">未标记</option><option value="confirmed">实报</option><option value="false_positive">误报</option></select>
        <span className="muted">共 {total} 条</span>
        <button onClick={() => exportLeak('csv')}>导出 CSV</button>
        <button onClick={() => exportLeak('json')}>导出 JSON</button>
        {canWrite() && tab === 'pan' && <button onClick={doResolveReal} title="需在系统设置配置盘他账号；每条约消耗站内积分">补全真实地址</button>}
        {canWrite() && <button disabled={!recSel.size} onClick={doBatchDelete}>删除所选（{recSel.size}）</button>}
        {canWrite() && <button style={{ marginLeft: 'auto' }} disabled={aiAllBusy || aiSpin.spinning} onClick={doAIAll}>{aiAllBusy || aiSpin.spinning ? '研判中…' : '🤖 AI全部研判'}</button>}
        {aiSpin.badge}
        {canWrite() && <button onClick={doClear}>全部删除</button>}</div>
      <Table cols={['created_at', 'severity', 'page_title', 'web_url', 'url', 'anchor', 'detail', 'mark']} rows={rows}
        selectable selected={recSel} onSelect={toggleRec}
        onRow={(r: any) => setDetail(r)}
        actions={(r: any) => (canWrite() ? (<span>
          <button disabled={aiBusy === r.id} onClick={() => doAI(r.id)}>{aiBusy === r.id ? '研判中…' : 'AI研判'}</button>
          <button onClick={() => doMark(r.id, 'confirmed')}>实报</button>
          <button onClick={() => doMark(r.id, 'false_positive')}>误报</button>
          {r.mark && <button onClick={() => doMark(r.id, '')}>取消</button>}
          <button onClick={() => { api.weaknessDelete(r.id).then(() => load()); }}>删除</button></span>) : null)} />
      <Pager total={total} page={pg} setPage={setPg} size={pSize} setSize={setPSize} />
      {impMsg && <div className="muted" style={{ marginTop: 6 }}>{impMsg}</div>}</Card>
    {detail && (<div className="modal" onClick={() => setDetail(null)}><div className="modal-body" onClick={(e) => e.stopPropagation()}>
      <div className="modal-head"><h3>{label(detail.type)} · {detail.page_title}</h3><button onClick={() => setDetail(null)}>关闭</button></div>
      <div className="profile">
        <div><b>来源：</b>{cell(detail.web_url)}　<b>等级：</b><SevTag sev={detail.severity} />　<b>标记：</b>{MARK_LABEL[detail.mark] || '未标记'}</div>
        <div style={{ marginTop: 6, wordBreak: 'break-all' }}><b>URL：</b>{cell(detail.url)}</div>
        <div style={{ marginTop: 6 }}><b>详情：</b>{cell(detail.detail)}</div>
        <div style={{ marginTop: 6 }}><b>标签：</b>{cell(detail.anchor)}</div>
        <h4>{detail.type === 'panleak' ? '文件列表' : '代码/文档原文'}</h4>
        <pre className="logs" style={{ maxHeight: 260, whiteSpace: 'pre-wrap' }}>{detail.evidence || '（无）'}</pre>
        <h4>{detail.type === 'panleak' ? '资源元数据' : '关联情报（原文解析）'}</h4>
        <pre className="logs" style={{ maxHeight: 200, whiteSpace: 'pre-wrap' }}>{detail.context || '（无）'}</pre>
        {detail.ai_reasoning && <div style={{ marginTop: 8 }}><b>AI 研判：</b>{detail.ai_mark || '-'}（置信度 {detail.ai_confidence || '-'}）<div className="muted">{detail.ai_reasoning}</div></div>}
      </div></div></div>)}
  </div>);
}

// 弱点管理：链接爬取（暗链/坏链/敏感字）+ WIH JS 敏感信息检测结果归并展示
function WeaknessPanel({ pid }: { pid: number }) { const [rows, setRows] = useState<any[]>([]); const [total, setTotal] = useState(0); const [pg, setPg] = useState(1);
  const [pSize, setPSize] = usePageSize();
  const [type, setType] = useState(''); const [q, setQ] = useState(''); const [msg, setMsg] = useState(''); const [markF, setMarkF] = useState('');
  const [aiBusy, setAiBusy] = useState(0); const [aiAllBusy, setAiAllBusy] = useState(false);
  const [aiAllTick, setAiAllTick] = useState(0);
  const aiSpin = useAISpinning(aiAllTick);
  const [detail, setDetail] = useState<any>(null);
  const [cfg, setCfg] = useState<any>(null);
  useEffect(() => { setPg(1); }, [pid, type, markF]);
  const tkWeak = useTopicTick('weaknesses');
  useEffect(() => { const t = setTimeout(() => { api.weaknesses(pid, pg, pSize, q, type, markF).then((d) => { setRows(d.items || []); setTotal(d.total || 0); if (!(d.items || []).length && pg > 1) setPg(pg - 1); }).catch(() => undefined); }, q ? 300 : 0); return () => clearTimeout(t); }, [pid, pg, pSize, q, type, markF, tkWeak]);
  // reload 立即按当前筛选重拉（清空等操作后马上刷新列表，不等事件 tick/30s 轮询）
  const reload = () => api.weaknesses(pid, pg, pSize, q, type, markF).then((d) => { setRows(d.items || []); setTotal(d.total || 0); if (!(d.items || []).length && pg > 1) setPg(pg - 1); }).catch(() => undefined);
  const doMark = async (id: number, mark: string) => { try { await api.weaknessMark(id, mark); setRows(rows.map((x) => x.id === id ? { ...x, mark } : x)); if (detail?.id === id) setDetail({ ...detail, mark }); } catch (e: any) { setMsg(e.message); } };
  const doAI = async (id: number) => { setAiBusy(id); setMsg(''); try { const v = await api.weaknessAI(id); setRows(rows.map((x) => x.id === id ? { ...x, mark: v.mark, ai_mark: v.mark, ai_confidence: v.confidence, ai_reasoning: v.reasoning } : x)); if (detail?.id === id) setDetail({ ...detail, mark: v.mark, ai_mark: v.mark, ai_confidence: v.confidence, ai_reasoning: v.reasoning }); setMsg('AI 研判：' + (v.mark || '-') + '（' + (v.confidence || '') + '）' + (v.reasoning || '')); } catch (e: any) { setMsg('AI 失败: ' + e.message); } finally { setAiBusy(0); } };
  const doAIAll = async () => { setAiAllBusy(true); setMsg(''); try { const r = await api.weaknessAIAll(pid); setMsg(r.count > 0 ? `AI 全量研判已启动：${r.count} 个弱点，将自动分批直至全部完成` : (r.note || '无未标记弱点需要研判')); setAiAllTick((t) => t + 1); } catch (e: any) { setMsg('AI 失败: ' + e.message); } finally { setAiAllBusy(false); } };
  useEffect(() => { api.getWeaknessSettings().then(setCfg).catch(() => undefined); }, []);
  // 主保存按钮：同时保存弱点设置与订阅配置（此前只保存弱点设置，订阅的文件勾选
  // 状态需另点"保存订阅配置"——用户改了勾选点上方"保存"看似生效实则丢失）
  const saveCfg = async () => {
    try {
      const r = await api.setWeaknessSettings(cfg);
      if (cfg.senssub) {
        try { await api.setSensSub(cfg.senssub); } catch { /* 订阅保存失败不阻断主设置 */ }
      }
      setCfg({ ...r, senssub: cfg.senssub });
      setMsg('已保存并即时生效（含订阅配置）');
    } catch (e: any) { setMsg(e.message); }
  };
  // 敏感字词库订阅（默认预设 konsheng/Sensitive-lexicon，可自定义任意 GitHub/自定义源）
  const [subBusy, setSubBusy] = useState(false); const [subMsg, setSubMsg] = useState<any>(null);
  const [discBusy, setDiscBusy] = useState(false);
  const [wmOpen, setWmOpen] = useState(false);
  const sub: any = cfg?.senssub || null;
  const setSubEffective = (n: number) => setCfg((c: any) => ({ ...c, senssub: { ...c.senssub, state: { ...c.senssub?.state, word_count: n } } }));
  const patchSub = (p: any) => setCfg({ ...cfg, senssub: { ...sub, ...p } });
  const toggleSubFile = (path: string, on: boolean) => patchSub({ files: (sub.files || []).map((f: any) => (f.path === path ? { ...f, enabled: on } : f)) });
  const addSubFile = async () => {
    const path = await askText('新增词库文件', '相对路径，如 Vocabulary/xxx.txt');
    if (!path) return;
    if ((sub.files || []).some((f: any) => f.path === path)) { setSubMsg({ ok: false, text: '该文件已在清单中' }); return; }
    const name = (await askText('显示名（可留空）', '')) || path;
    patchSub({ files: [...(sub.files || []), { path, name, enabled: true }] });
  };
  const delSubFile = (path: string) => patchSub({ files: (sub.files || []).filter((f: any) => f.path !== path) });
  const restorePreset = async () => {
    if (!(await askConfirm('恢复默认预设（konsheng/Sensitive-lexicon）？当前自定义配置将被覆盖'))) return;
    try { const r = await api.setSensSub({ preset: true }); setCfg({ ...cfg, senssub: r }); setSubMsg({ ok: true, text: '已恢复默认预设（未保存，点"保存订阅配置"生效）' }); } catch (e: any) { setSubMsg({ ok: false, text: e.message }); }
  };
  const doDiscover = async () => {
    setDiscBusy(true); setSubMsg(null);
    try {
      const r = await api.discoverSensSub(sub.base || '');
      const known = new Set((sub.files || []).map((f: any) => f.path));
      const add = ((r.files || []) as string[]).filter((p) => !known.has(p)).map((p) => ({ path: p, name: (p.split('/').pop() || p).replace(/\.txt$/i, ''), enabled: false }));
      if (add.length) patchSub({ files: [...(sub.files || []), ...add] });
      setSubMsg({ ok: true, text: `发现 ${r.files?.length || 0} 个 txt 文件${add.length ? `，新增 ${add.length} 个（默认未勾选）` : ''}` });
    } catch (e: any) { setSubMsg({ ok: false, text: e.message }); } finally { setDiscBusy(false); }
  };
  const saveSub = async () => { try { const r = await api.setSensSub(sub); setCfg({ ...cfg, senssub: r }); setSubMsg({ ok: true, text: '订阅配置已保存' }); } catch (e: any) { setSubMsg({ ok: false, text: e.message }); } };
  const doUpdateSub = async () => { setSubBusy(true); setSubMsg(null); try { const v = await api.updateSensSub(sub); setCfg({ ...cfg, senssub: v }); setSubMsg(v.state?.last_ok ? { ok: true, text: `更新成功：${v.state.word_count} 词` } : { ok: false, text: '部分文件拉取失败，见状态明细' }); } catch (e: any) { setSubMsg({ ok: false, text: e.message }); } finally { setSubBusy(false); } };
  const TYPES: [string, string][] = [['', '全部'], ['darklink', '暗链'], ['brokenlink', '坏链'], ['sensword', '敏感字'], ['wih', '敏感信息']];
  // 导出当前筛选（类型/搜索/标记）下的全部弱点，口径与列表一致
  const exportWeakness = (format: string) => {
    const qs = `project_id=${pid}&type=weaknesses&q=${encodeURIComponent(q)}&wk=${type}&mark=${markF}&format=${format}`;
    fetch(`/api/export?${qs}`, { headers: { Authorization: `Bearer ${getToken()}` } })
      .then((r) => r.blob()).then((b) => {
        const a = document.createElement('a');
        a.href = URL.createObjectURL(b);
        a.download = `weaknesses.${format}`;
        a.click();
      });
  };
  return (<div>
    <Card title="弱点管理"><div className="toolbar">
      {TYPES.map(([v, l]) => (<button key={v} className={type === v ? 'active' : ''} onClick={() => setType(v)}>{l}</button>))}
      <input className="search" placeholder="搜索站点 / 链接 / 详情…" value={q} onChange={(e) => { setQ(e.target.value); setPg(1); }} />
      <select value={markF} onChange={(e) => { setMarkF(e.target.value); setPg(1); }}>
        <option value="">全部标记</option><option value="unmarked">未标记</option><option value="confirmed">实报</option><option value="false_positive">误报</option></select>
      <span className="muted">共 {total} 条</span>
      <button onClick={() => exportWeakness('csv')}>导出 CSV</button>
      <button onClick={() => exportWeakness('json')}>导出 JSON</button>
      {canWrite() && <button style={{ marginLeft: 'auto' }} disabled={aiAllBusy || aiSpin.spinning} onClick={doAIAll}>{aiAllBusy || aiSpin.spinning ? '研判中…' : '🤖 AI全部研判'}</button>}
      {aiSpin.badge}
      {canWrite() && <button onClick={async () => { if (await askConfirm('清空当前筛选类型的全部弱点？')) { const r = await api.weaknessClear(pid, type); setMsg('已清空 ' + (r.deleted || 0) + ' 条'); setPg(1); reload(); } }}>清空</button>}</div>
      <Table cols={['created_at', 'type', 'severity', 'web_url', 'page_url', 'url', 'anchor', 'status_code', 'detail', 'mark']} rows={rows} onRow={(r: any) => setDetail(r)}
        actions={(r: any) => (canWrite() ? (<span>
          <button disabled={aiBusy === r.id} onClick={() => doAI(r.id)}>{aiBusy === r.id ? '研判中…' : 'AI研判'}</button>
          <button onClick={() => doMark(r.id, 'confirmed')}>实报</button>
          <button onClick={() => doMark(r.id, 'false_positive')}>误报</button>
          {r.mark && <button onClick={() => doMark(r.id, '')}>取消</button>}
          <button onClick={() => { api.weaknessDelete(r.id).then(() => { setTotal(total - 1); setRows(rows.filter((x) => x.id !== r.id)); }); }}>删除</button></span>) : null)} />
      <Pager total={total} page={pg} setPage={setPg} size={pSize} setSize={setPSize} />
      {msg && <div className="muted" style={{ marginTop: 6 }}>{msg}</div>}</Card>
    {detail && (<div className="modal" onClick={() => setDetail(null)}><div className="modal-body" onClick={(e) => e.stopPropagation()}>
      <div className="modal-head"><h3>弱点详情</h3><button onClick={() => setDetail(null)}>关闭</button></div>
      <div className="profile">
        <div><b>类型：</b>{label(detail.type)}　<b>等级：</b><SevTag sev={detail.severity} />　<b>标记：</b>{MARK_LABEL[detail.mark || ''] || '未标记'}</div>
        <div><b>所属站点：</b>{detail.web_url}</div>
        <div style={{ wordBreak: 'break-all' }}><b>所属页面：</b>{detail.page_url || '-'}</div>
        <div><b>页面标题：</b>{detail.page_title || '-'}</div>
        <div style={{ wordBreak: 'break-all' }}><b>URL：</b>{detail.url}</div>
        {detail.anchor && <div><b>锚文本：</b>{detail.anchor}</div>}
        {detail.status_code ? <div><b>状态码：</b>{detail.status_code}</div> : null}
        {detail.detail && <div><b>详情：</b>{detail.detail}</div>}
        {detail.evidence && (<><h4>命中内容</h4><pre className="logs">{detail.evidence}</pre></>)}
        {detail.context ? (<><h4>引用位置（该 URL 在页面中出现的地方）</h4><pre className="logs">{detail.context}</pre></>) : (<div className="muted" style={{ marginTop: 8 }}>引用位置：该弱点产生于旧版本扫描或非链接类检测，重新扫描对应站点可补充。</div>)}
        {(detail.ai_mark || detail.ai_reasoning) ? (<>
          <h4>AI 研判结果</h4>
          <div><b>结论：</b>{MARK_LABEL[detail.ai_mark] || detail.ai_mark}　{detail.ai_confidence && <><b>置信度：</b>{detail.ai_confidence}</>}</div>
          {detail.ai_reasoning && <pre className="logs" style={{ marginTop: 6 }}>{detail.ai_reasoning}</pre>}
        </>) : (<div className="muted" style={{ marginTop: 8 }}>AI 研判结果：尚未研判，点上方「🤖 AI研判」生成。</div>)}
        {canWrite() && <div style={{ marginTop: 10 }}><button disabled={aiBusy === detail.id} onClick={() => doAI(detail.id)}>{aiBusy === detail.id ? 'AI 研判中…' : '🤖 AI研判'}</button>
          <button onClick={() => doMark(detail.id, 'confirmed')}>实报</button>
          <button onClick={() => doMark(detail.id, 'false_positive')}>误报</button>
          {detail.mark && <button onClick={() => doMark(detail.id, '')}>取消</button>}</div>}
      </div></div></div>)}
    {cfg && (<Card title="弱点检测设置"><div className="form">
      <div className="toolbar"><label className="inline"><input type="checkbox" checked={!!cfg.enabled} onChange={(e) => setCfg({ ...cfg, enabled: e.target.checked })} />扫描时执行弱点检测（链接爬取/暗链/坏链/敏感字/敏感信息）</label>
        <label className="inline"><input type="checkbox" checked={!cfg.dark_verify_disabled} onChange={(e) => setCfg({ ...cfg, dark_verify_disabled: !e.target.checked })} />暗链目标内容核验（隐藏外链请求目标页并命中暗链关键词才报）</label></div>
      <div className="toolbar">
        <label>每站点最大爬取页面数（0=无限制）<NumInput width={90} value={cfg.max_pages || ''} min={0} placeholder="无上限" onChange={(v) => setCfg({ ...cfg, max_pages: v })} /></label>
        <label>每站点最大检查链接数（0=无限制）<NumInput width={90} value={cfg.max_links || ''} min={0} placeholder="无上限" onChange={(v) => setCfg({ ...cfg, max_links: v })} /></label>
        <label>每站文档个人信息扫描上限（0=无限制）<NumInput width={90} value={cfg.max_docs_per_site || ''} min={0} placeholder="默认40" onChange={(v) => setCfg({ ...cfg, max_docs_per_site: v })} /></label>
        <label>单站爬取时间上限(分)（0=默认30）<NumInput width={90} value={cfg.per_site_crawl_minutes || ''} min={0} max={1440} deferCommit placeholder="默认30" onChange={(v) => setCfg({ ...cfg, per_site_crawl_minutes: v })} /></label></div>
      <div className="form-row">
        <label>词库·手动部分（每行一个；敏感字与暗链关键词共用，与下方订阅词库合并生效）<textarea rows={6} style={{ width: 320 }} value={(cfg.sensitive_words || []).join('\n')} onChange={(e) => setCfg({ ...cfg, sensitive_words: e.target.value.split('\n').map((x: string) => x.trim()).filter(Boolean) })} /></label>
        <label>坏链/暗链忽略域名（后缀匹配，不探测坏链也不判暗链，每行一个）<textarea rows={6} style={{ width: 320 }} value={(cfg.broken_ignore_hosts || []).join('\n')} onChange={(e) => setCfg({ ...cfg, broken_ignore_hosts: e.target.value.split('\n').map((x: string) => x.trim()).filter(Boolean) })} /></label></div>
      {sub && (<div style={{ marginTop: 12, borderTop: '1px solid var(--border)', paddingTop: 10 }}>
        <b style={{ fontSize: 13 }}>敏感字词库订阅</b> <span className="muted">订阅任意 GitHub 敏感词仓库或自定义 raw 源（默认预设 konsheng/Sensitive-lexicon，MIT），勾选文件定期拉取，与手动词库合并参与检测</span>
        <div className="toolbar" style={{ marginTop: 6 }}>
          <label>订阅源<input style={{ width: 380 }} placeholder="https://github.com/owner/repo 或 raw 基址" value={sub.base || ''} onChange={(e) => patchSub({ base: e.target.value })} /></label>
          <button disabled={discBusy} onClick={doDiscover} title="拉取 GitHub 仓库文件列表（.txt），勾选后纳入订阅">{discBusy ? '发现中…' : '发现文件'}</button>
          <button onClick={addSubFile}>＋ 文件</button>
          <button onClick={restorePreset}>恢复预设</button>
        </div>
        <div className="toolbar">
          <label className="inline"><input type="checkbox" checked={!!sub.auto_update} onChange={(e) => patchSub({ auto_update: e.target.checked })} />每日自动更新</label>
          <label>更新时刻<input style={{ width: 70 }} placeholder="02:00" value={sub.update_time || ''} onChange={(e) => patchSub({ update_time: e.target.value })} /></label>
          <label>镜像前缀（直连失败重试，空=禁用）<input style={{ width: 200 }} placeholder="https://ghproxy.com/" value={sub.mirror || ''} onChange={(e) => patchSub({ mirror: e.target.value })} /></label>
          <button disabled={subBusy} onClick={doUpdateSub} title="保存当前勾选并立即拉取">{subBusy ? '更新中…' : '立即更新'}</button>
          <button onClick={saveSub}>保存订阅配置</button>
          {subMsg && <span className={subMsg.ok ? 'ok' : 'err'}>{subMsg.text}</span>}
        </div>
        <div className="muted" style={{ marginTop: 4 }}>
          上次更新：{sub.state?.last_update || '从未'}{sub.state?.last_ok ? `（成功，共 ${sub.state.word_count} 词）` : sub.state?.last_update ? '（部分文件失败）' : ''}
          {(sub.state?.errors || []).length > 0 && <span className="err"> 失败明细：{(sub.state.errors || []).join('；')}</span>}
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 14px', marginTop: 6, maxHeight: 130, overflowY: 'auto' }}>
          {(sub.files || []).map((f: any) => (
            <div key={f.path} className="inline" style={{ fontSize: 12, minWidth: 140 }} title={f.path}>
              {/* label 只包"启用"复选框与名称：✕/暗 若仍在 label 内，点击会触发 label 默认行为
                  勾选"启用"，其 onChange 的状态更新会覆盖删除/暗链勾选，表现为操作"不生效" */}
              <label className="inline" style={{ gap: 4 }}>
                <input type="checkbox" checked={!!f.enabled} onChange={(e) => toggleSubFile(f.path, e.target.checked)} />
                {f.name}{sub.state?.file_count?.[f.name] ? `（${sub.state.file_count[f.name]} 词）` : ''}
              </label>
              <input type="checkbox" checked={!!f.for_dark} title="该文件词表同时用作暗链关键词（外链锚文本/URL 匹配；内容审核类词库慎开，易误报）" style={{ marginLeft: 5 }} onChange={(e) => patchSub({ files: (sub.files || []).map((x: any) => (x.path === f.path ? { ...x, for_dark: e.target.checked } : x)) })} />
              <span style={{ opacity: .75 }}>暗</span>
              <span style={{ cursor: 'pointer', marginLeft: 4, opacity: .6 }} title={'移除 ' + f.path} onClick={(e) => { e.preventDefault(); e.stopPropagation(); delSubFile(f.path); }}>✕</span>
            </div>
          ))}
          {!(sub.files || []).length && <span className="muted" style={{ fontSize: 12 }}>暂无词库文件：可「发现文件」自动拉取仓库清单，或「＋ 文件」手工添加路径</span>}
        </div>
        {sub.state?.word_count > 0 && (<div className="toolbar" style={{ marginTop: 8 }}>
          <button onClick={() => setWmOpen(true)}>📦 管理词库</button>
          <span className="muted">词库共 {sub.state.word_count} 词（搜索 / 增补 / 删除）</span>
        </div>)}
        {wmOpen && (<SensWordsModal onClose={() => setWmOpen(false)} onEffective={setSubEffective} />)}
      </div>)}
      <div className="toolbar"><button onClick={saveCfg}>保存</button>{msg && <span className="muted">{msg}</span>}</div></div></Card>)}
    <WihPanel /></div>); }

// 日志管理：用户操作日志 / 登录日志 / 代理故障切换日志（system_logs 统一视图）+
// 变化监控视图切换（原独立导航页并入此工具栏，#changes 直达路由保留兼容旧书签）
function LogsPanel({ pid }: { pid: number }) { const [rows, setRows] = useState<any[]>([]); const [total, setTotal] = useState(0); const [pg, setPg] = useState(1);
  const [pSize, setPSize] = usePageSize();
  const [type, setType] = useState(''); const [q, setQ] = useState(''); const [msg, setMsg] = useState('');
  useEffect(() => { setPg(1); }, [type]);
  useEffect(() => { const t = setTimeout(() => { api.systemLogs(pg, pSize, q, type).then((d) => { setRows(d.items || []); setTotal(d.total || 0); if (!(d.items || []).length && pg > 1) setPg(pg - 1); }).catch(() => undefined); }, q ? 300 : 0); return () => clearTimeout(t); }, [pg, pSize, q, type]);
  // reload 立即重拉当前筛选（清空等操作后马上刷新列表）
  const reload = () => api.systemLogs(pg, pSize, q, type).then((d) => { setRows(d.items || []); setTotal(d.total || 0); if (!(d.items || []).length && pg > 1) setPg(pg - 1); }).catch(() => undefined);
  const TYPES: [string, string][] = [['', '全部'], ['op', '操作日志'], ['login', '登录日志'], ['proxy_health', '代理切换日志'], ['console', 'Console 运行日志'], ['changes', '变化监控']];
  const isChg = type === 'changes';
  return (<Card title="日志管理"><div className="toolbar">
    {TYPES.map(([v, l]) => (<button key={v} className={type === v ? 'active' : ''} onClick={() => setType(v)}>{l}</button>))}
    {!isChg && <><input className="search" placeholder="搜索用户 / 动作 / 对象 / 结果 / Console 内容…" value={q} onChange={(e) => { setQ(e.target.value); setPg(1); }} />
    <span className="muted">共 {total} 条</span>
    {isAdmin() && <button style={{ marginLeft: 'auto' }} onClick={async () => { if (await askConfirm('确认清空全部系统日志？')) { const r = await api.systemLogsClear(); setMsg('已清空 ' + (r.deleted || 0) + ' 条'); setPg(1); reload(); } }}>清空</button>}</>}
  </div>
    {isChg ? (pid > 0 ? <ChangesView pid={pid} /> : <p className="hint">变化监控按项目记录资产变化，请先创建/选择项目。</p>)
      : (<><Table cols={['created_at', 'username', 'action', 'object', 'client_ip', 'result']} rows={rows} />
      <Pager total={total} page={pg} setPage={setPg} size={pSize} setSize={setPSize} />
      {msg && <div className="muted" style={{ marginTop: 6 }}>{msg}</div>}</>)}</Card>); }

// 资产变化记录视图（无 Card 包裹，供日志管理页内嵌与独立 Changes 组件共用）
function ChangesView({ pid }: { pid: number }) { const [rows, setRows] = useState<any[]>([]); const [total, setTotal] = useState(0); const [pg, setPg] = useState(1);
  const [pSize, setPSize] = usePageSize();
  const [q, setQ] = useState(''); const [type, setType] = useState(''); const [change, setChange] = useState('');
  useEffect(() => { setPg(1); }, [pid]);
  useEffect(() => { const t = setTimeout(() => { api.changes(pid, pg, pSize, q, type, change).then((d) => { setRows(d.items || []); setTotal(d.total || 0); if (!(d.items || []).length && pg > 1) setPg(pg - 1); }).catch(() => undefined); }, q ? 300 : 0); return () => clearTimeout(t); }, [pid, pg, pSize, q, type, change]);
  return (<>
    <div className="toolbar">
    <input className="search" placeholder="搜索资产 / 详情…" value={q} onChange={(e) => { setQ(e.target.value); setPg(1); }} />
    <select value={type} onChange={(e) => { setType(e.target.value); setPg(1); }}>
      <option value="">全部类型</option><option value="ip">IP</option><option value="domain">域名</option>
      <option value="port">端口</option><option value="web">Web</option><option value="url">URL</option><option value="vuln">漏洞</option></select>
    <select value={change} onChange={(e) => { setChange(e.target.value); setPg(1); }}>
      <option value="">全部变化</option><option value="add">新增</option><option value="remove">移除</option></select>
    <span className="muted">共 {total} 条</span></div>
    <Table cols={['created_at', 'change', 'asset_type', 'asset', 'detail']} rows={rows} />
    <Pager total={total} page={pg} setPage={setPg} size={pSize} setSize={setPSize} /></>);
}

function Changes({ pid }: { pid: number }) {
  return (<Card title="资产变化记录"><ChangesView pid={pid} /></Card>); }

function ImportPanel({ pid }: { pid: number }) { const [content, setContent] = useState(''); const [msg, setMsg] = useState('');
  const submit = async (e: React.FormEvent) => { e.preventDefault(); try { const r = await api.importAssets(pid, content, 'mixed'); setMsg(`IP ${r.ips}（新增 ${r.new_ips}），域名 ${r.domains}，URL ${r.urls}`); setContent(''); } catch (ex: any) { setMsg(ex.message); } };
  return (<div><Card title="资产导入"><form className="form" onSubmit={submit}>
    <textarea rows={5} placeholder={'192.168.1.1\nexample.com\nhttps://example.com'} value={content} onChange={(e) => setContent(e.target.value)} required />
    <button type="submit">导入</button>{msg && <div className="ok">{msg}</div>}</form></Card>
    <CertCollectPanel pid={pid} />
    <OrgCollectPanel pid={pid} />
    <MappingQueryPanel pid={pid} /></div>); }

// 证书透明度即时收集：crt.name 主源 / crt.sh 备用，查询 CT 日志历史子域，勾选后导入为项目域名资产
function CertCollectPanel({ pid }: { pid: number }) { const [domain, setDomain] = useState(''); const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<any>(null); const [items, setItems] = useState<string[]>([]); const [sel, setSel] = useState<Set<string>>(new Set());
  const run = async (e: React.FormEvent) => { e.preventDefault(); setBusy(true); setMsg(null); setItems([]); setSel(new Set());
    try { const r = await api.ctCollect(domain.trim()); setItems(r.items || []); setSel(new Set(r.items || [])); setMsg(r); } catch (ex: any) { setMsg({ error: ex.message }); } finally { setBusy(false); } };
  const toggle = (d: string) => { const n = new Set(sel); if (n.has(d)) { n.delete(d); } else { n.add(d); } setSel(n); };
  const doImport = async () => { if (!sel.size) return; try { const r = await api.importAssets(pid, [...sel].join('\n'), 'domain'); setMsg({ imported: `已导入 ${r.domains} 个域名（新增 ${r.new_domains ?? '-'}），导入后由扫描任务/实时扫描纳入后续检测` }); } catch (ex: any) { setMsg({ error: ex.message }); } };
  return (<Card title="证书透明度收集"><form className="form" onSubmit={run}><div className="toolbar">
    <input className="search" placeholder="根域名（如 example.com）" value={domain} onChange={(e) => setDomain(e.target.value)} required />
    <button type="submit" disabled={busy}>{busy ? '收集中…' : '查询子域'}</button>
    {msg?.error && <span className="err">{msg.error}</span>}
    {msg?.total > 0 && <span className="muted">命中 {msg.total} 个子域（来源 {msg.source}）</span>}
    {msg && !msg.error && msg.total === 0 && <span className="muted">未收集到子域（两源均无记录或不可达）</span>}</div>
    {items.length > 0 && (<div>
      <div className="toolbar" style={{ marginTop: 6 }}>
        <label className="inline"><input type="checkbox" checked={sel.size === items.length} onChange={(e) => setSel(e.target.checked ? new Set(items) : new Set())} />全选（{sel.size}/{items.length}）</label>
        <button type="button" disabled={!sel.size} onClick={doImport}>导入所选为域名资产</button>
        {msg?.imported && <span className="ok">{msg.imported}</span>}</div>
      <div style={{ maxHeight: 220, overflowY: 'auto', marginTop: 4 }}><table className="tbl"><thead><tr>
        <th style={{ width: 30 }}></th><th>子域名</th></tr></thead>
        <tbody>{items.map((d: string) => (<tr key={d}>
          <td><input type="checkbox" checked={sel.has(d)} onChange={() => toggle(d)} /></td>
          <td style={{ wordBreak: 'break-all' }}>{d}</td>
        </tr>))}</tbody></table></div>
    </div>)}
  </form></Card>); }

function MappingQueryPanel({ pid }: { pid: number }) { const [target, setTarget] = useState(''); const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<any>(null); const [sample, setSample] = useState<any[]>([]);
  const run = async (e: React.FormEvent) => { e.preventDefault(); setBusy(true); setMsg(null); setSample([]);
    try { const r = await api.mappingQuery(pid, target.trim()); setSample(r.sample || []); setMsg(r); } catch (ex: any) { setMsg({ error: ex.message }); } finally { setBusy(false); } };
  return (<Card title="空间测绘查询"><form className="form" onSubmit={run}><div className="toolbar">
    <input className="search" placeholder="IP 或域名" value={target} onChange={(e) => setTarget(e.target.value)} required />
    <button type="submit" disabled={busy}>{busy ? '测绘中…' : '立即测绘并入库'}</button></div>
    {msg && !msg.error && <div className="ok">共 {msg.total} 条，存活 {msg.verified_alive}</div>}
    {msg?.error && <div className="err">{msg.error}</div>}
    {sample.length > 0 && <Table cols={['Provider', 'IP', 'Port', 'URL', 'Title']} rows={sample} />}</form></Card>); }

// 公司资产收集：按公司名称向支持组织维度的测绘引擎（FOFA org=/Quake org:/Shodan org:/0.zone 标题）
// 查询其互联网资产，存活探测后入库当前项目
function OrgCollectPanel({ pid }: { pid: number }) { const [org, setOrg] = useState(''); const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<any>(null); const [sample, setSample] = useState<any[]>([]);
  const run = async (e: React.FormEvent) => { e.preventDefault(); if (!org.trim()) return; setBusy(true); setMsg(null); setSample([]);
    try { const r = await api.mappingQueryOrg(pid, org.trim()); setSample(r.sample || []); setMsg(r); } catch (ex: any) { setMsg({ error: ex.message }); } finally { setBusy(false); } };
  const provDesc = msg?.by_provider ? Object.entries(msg.by_provider).map(([k, v]: any) => `${k} ${v} 条`).join(' / ') : '';
  return (<Card title="公司资产收集"><form className="form" onSubmit={run}>
    <div className="toolbar">
      <input className="search" placeholder="公司名称（如 杭州科技职业技术学院）" value={org} onChange={(e) => setOrg(e.target.value)} required style={{ width: 320 }} />
      <button type="submit" disabled={busy}>{busy ? '收集中…' : '查询公司互联网资产并入库'}</button>
      <span className="muted">经 FOFA / Quake / Shodan / 0.zone 组织维度查询（以系统设置→空间测绘中已启用的引擎为准）</span></div>
    {msg && !msg.error && (<div className="ok">
      共 {msg.total} 条（{provDesc}），存活 {msg.verified_alive}；入库新增 IP {msg.new_ips} / 域名 {msg.new_domains} / 端口 {msg.new_ports} / Web {msg.new_webs}，入库后由扫描任务/实时扫描纳入后续检测</div>)}
    {msg?.error && <div className="err">{msg.error}</div>}
    {msg?.errors && Object.keys(msg.errors).length > 0 && <div className="muted">引擎错误：{Object.entries(msg.errors).map(([k, v]: any) => `${k}：${(v as string).slice(0, 60)}`).join('；')}</div>}
    {sample.length > 0 && <Table cols={['Provider', 'IP', 'Port', 'URL', 'Title']} rows={sample} />}</form></Card>); }

// 自定义端口范围（任务端口选择「自定义」时使用）：内置默认 38 个 Web/管理端口，
// 仅当手动填写并保存后才覆盖默认值；「恢复默认」= 清除保存值。（格式 80,443,8000-8100）
function CustomPortsSettings() {
  const [spec, setSpec] = useState('');       // 输入框内容（未保存时显示内置默认）
  const [isDefault, setIsDefault] = useState(true);
  const [count, setCount] = useState(0);
  const [msg, setMsg] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const load = () => api.getCustomPorts().then((r) => {
    const eff = r.effective || {};
    setSpec(eff.is_default ? (eff.effective || '') : (r.ports || ''));
    setIsDefault(!!eff.is_default);
    setCount(eff.count || 0);
  }).catch(() => undefined);
  useEffect(() => { load(); }, []);
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.setCustomPorts(spec.trim());
      setMsg({ ok: true, text: r.is_default ? '已清除：使用内置默认端口（38 个）' : `已保存：共 ${r.count} 个端口` });
      load();
    } catch (e: any) { setMsg({ ok: false, text: e.message }); } finally { setBusy(false); }
  };
  return (<Card title="自定义端口范围"><div className="form">
    <div className="form-row">
      <label className="wide">端口列表
        <input placeholder="如 80,443,8000-8100,9000-9100" value={spec}
          onChange={(e) => setSpec(e.target.value)} style={{ width: 520 }} />
      </label>
      <div className="toolbar"><button onClick={save} disabled={busy}>{busy ? '保存中…' : '保存'}</button>
        {!isDefault && <button disabled={busy} onClick={async () => { setBusy(true); try { await api.setCustomPorts(''); setMsg({ ok: true, text: '已恢复内置默认端口（38 个）' }); load(); } catch (e: any) { setMsg({ ok: false, text: e.message }); } finally { setBusy(false); } }}>恢复默认</button>}
        <span className="muted">{isDefault ? `当前使用内置默认（${count} 个）` : `当前已自定义（${count} 个）`}</span>
        {msg && <span className={msg.ok ? 'ok' : 'err'}>{msg.text}</span>}</div>
    </div>
    <p className="hint">任务创建时勾选「自定义端口」即使用此处端口。内置默认 38 个 Web/管理端口（80,81,82,83,85,88,443,888,3443,4430,4433,4443,5443,7001,8000-8003,8008-8010,8080-8083,8086,8088,8089,8090,8443,8888,9000,9043,9100,9200,9443,9999,10443）；<b>只有手动填写并保存后才会覆盖默认值</b>，「恢复默认」可清除保存值。</p>
  </div></Card>);
}

// 网盘检测（盘他）独立配置卡：认证头（Authorization: Bearer …）用于解析真实网盘分享地址。
// 保存时先取最新 mapping 再仅覆盖 pan_auth，避免与空间测绘卡片互相覆盖。
function PanSettings() {
  const [auth, setAuth] = useState('');
  const [msg, setMsg] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { api.getMapping().then((r) => setAuth((r.mapping || {}).pan_auth || '')).catch(() => undefined); }, []);
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.getMapping();
      await api.setMapping({ ...(r.mapping || {}), pan_auth: auth.trim() });
      setMsg({ ok: true, text: auth.trim() ? '已保存：网盘结果将解析真实分享地址' : '已保存：网盘结果只保存盘他详情页地址' });
    } catch (e: any) { setMsg({ ok: false, text: e.message }); } finally { setBusy(false); }
  };
  return (<Card title="网盘检测（盘他）"><div className="form">
    <div className="form-row">
      <label className="wide">认证头（Authorization）
        <input type="password" placeholder="Bearer eyJ…（可只填 token，自动补 Bearer 前缀）" value={auth} onChange={(e) => setAuth(e.target.value)} style={{ width: 520 }} />
      </label>
      <div className="toolbar"><button onClick={save} disabled={busy}>{busy ? '保存中…' : '保存'}</button>
        {msg && <span className={msg.ok ? 'ok' : 'err'}>{msg.text}</span>}</div>
    </div>
    <p className="hint">配置后：网盘结果入库与「补全真实地址」会解析真实网盘分享地址（每条消耗盘他站内积分，失败时保底详情页地址）；未配置：URL 直接保存盘他详情页地址。token 过期后在此更新即可。</p>
  </div></Card>);
}

function MappingSettings() {
  const [form, setForm] = useState<any>({});
  const [msg, setMsg] = useState('');
  const [target, setTarget] = useState('1.1.1.1');
  const [testing, setTesting] = useState(false);
  const [sample, setSample] = useState<any[]>([]);
  useEffect(() => {
    api.getMapping().then((r: any) => setForm(r.mapping || {})).catch(() => undefined);
  }, []);
  const save = async () => {
    setMsg('');
    try { const r = await api.setMapping(form); setMsg('已保存：' + (r.status || '')); } catch (e: any) { setMsg(e.message); }
  };
  const test = async () => {
    setTesting(true); setMsg(''); setSample([]);
    try {
      const r = await api.testMapping(form, target);
      setSample(r.results || []);
      const errs = Object.entries(r.errors || {}).map(([k, v]) => k + ': ' + v).join('；');
      const counts = Object.entries(r.counts || {}).map(([k, v]) => k + ' ' + v + ' 条').join('，');
      const skipped = (r.skipped || []).length ? '；未参与（未启用或未填密钥）：' + r.skipped.join('、') : '';
      setMsg('获取 ' + (r.total || 0) + ' 条' + (counts ? '（' + counts + '）' : '') + skipped + (errs ? '；失败：' + errs : ''));
    } catch (e: any) { setMsg(e.message); }
    finally { setTesting(false); }
  };
  const set = (k: string, v: any) => setForm((f: any) => ({ ...f, [k]: v }));
  const prov = (key: string, label: string, fields: [string, string, string][]) => (
    <div className="provider-row">
      <label className="inline">
        <input type="checkbox" checked={!!form[key + '_enable']} onChange={(e) => set(key + '_enable', e.target.checked)} />
        <b>{label}</b>
      </label>
      {fields.map(([k, label2, ph]) => (
        <label key={k} className={k.includes('base_url') ? 'wide' : ''}>{label2}
          <input type={k.includes('key') ? 'password' : 'text'} placeholder={ph} value={form[k] || ''} onChange={(e) => set(k, e.target.value)} style={k.endsWith('_interval_ms') ? { width: 110 } : undefined} />
        </label>
      ))}
    </div>
  );
  return (
    <Card title="空间测绘数据源（FOFA / Quake / Shodan / 0.zone / ZoomEye）">
      <div className="muted" style={{ marginBottom: 10 }}>
        勾选「资产收集」阶段的扫描任务自动调用已启用的测绘引擎扩展资产（结果先探活再入库，429 自动退避重试）；「资产导入」页支持即时测绘；测绘 API 直连，不走全局代理。FOFA/Quake 单次最多取 1000 条不翻页；Shodan/0.zone/ZoomEye 各自按「翻页上限」逐页拉取（每页一次调用消耗对应平台配额）
      </div>
      <div className="form">
        <div className="form-row">
          <label className="inline">
            <input type="checkbox" checked={!!form.enabled} onChange={(e) => set('enabled', e.target.checked)} />
            <b>启用空间测绘</b>
          </label>
          <label>单次查询条数<input type="number" value={form.size || 100} onChange={(e) => set('size', +e.target.value)} /></label>
          <label>请求间隔(毫秒)<input type="number" style={{ width: 80 }} value={form.interval_ms || 0} onChange={(e) => set('interval_ms', +e.target.value)} /></label>
          <label className="inline" title="公司名目标的资产收集默认经 FOFA/Quake/Shodan/0.zone 组织维度查询扩展资产；该查询常把共享 IP 上的无关租户资产一并带回，主体域名边界清晰时可停用（停用后公司资产收集仅走搜索引擎）">
            <input type="checkbox" checked={!!form.org_query_disable} onChange={(e) => set('org_query_disable', e.target.checked)} />
            停用公司名组织维度查询
          </label>
          <label className="inline" title="搜索引擎采集到的公司相关域名，逐个带入测绘引擎按域名/IP 精确查询关联资产（非组织维度关联，不带回共享 IP 租户）">
            <input type="checkbox" checked={!!form.search_map_disable} onChange={(e) => set('search_map_disable', e.target.checked)} />
            停用搜索引擎域名测绘关联
          </label>
          <label className="inline" title="搜索引擎采集到的域名按主域查询 0.zone 备案主体，与公司名一致才入库并进入测绘关联；不一致或无备案记录丢弃（ICP 查询失败放行）。需要 0.zone Key">
            <input type="checkbox" checked={!!form.icp_check_disable} onChange={(e) => set('icp_check_disable', e.target.checked)} />
            停用搜索引擎域名 ICP 备案校验
          </label>
          <label className="inline" title="默认强匹配：备案主体与公司名归一化全等才入库（上级单位/附属机构等子串关系不算一致）。勾选后改宽松包含：附属机构与简称场景也能入库，代价是上级单位资产可能一并混入">
            <input type="checkbox" checked={!!form.icp_loose_match} onChange={(e) => set('icp_loose_match', e.target.checked)} />
            ICP 宽松包含匹配
          </label>
        </div>
        {prov('fofa', 'FOFA', [['fofa_key', 'API Key', 'FOFA API 密钥'], ['fofa_base_url', 'Base URL（留空默认）', 'https://fofa.info/api/v1/search/all'], ['fofa_interval_ms', '间隔(ms)', '0=默认 1200']])}
        {prov('quake', 'Quake（360）', [['quake_key', 'API Token', 'X-QuakeToken'], ['quake_base_url', 'Base URL', 'https://quake.360.net/api/v3/search/quake_service'], ['quake_interval_ms', '间隔(ms)', '0=默认 800']])}
        {prov('shodan', 'Shodan', [['shodan_key', 'API Key', 'Shodan API 密钥'], ['shodan_base_url', 'Base URL', 'https://api.shodan.io/shodan/host/search'], ['shodan_interval_ms', '间隔(ms)', '0=默认 1100'], ['shodan_pages', '资产收集翻页上限', '每检索词最多页数，默认 10（资产收集/即时测绘用）']])}
          {prov('zerozone', '0.zone', [['zerozone_key_id', 'Key ID', 'zone_key_id'], ['zerozone_base_url', 'Base URL', 'https://0.zone/api/data/'], ['zerozone_interval_ms', '间隔(ms)', '0=默认 1100'], ['zerozone_pages', '资产收集翻页上限', '每检索词最多页数，默认 10（资产收集/即时测绘用）']])}
        {prov('zoomeye', 'ZoomEye', [['zoomeye_key', 'API Key', 'ZoomEye API 密钥'], ['zoomeye_base_url', 'Base URL', 'https://api.zoomeye.org/v2/search'], ['zoomeye_interval_ms', '间隔(ms)', '0=默认 1100'], ['zoomeye_pages', '资产收集翻页上限', '每检索词最多页数，默认 10（资产收集/即时测绘用）']])}
        <div className="toolbar">
          <button onClick={save}>保存并生效</button>
          <input placeholder="测试目标（IP/域名）" value={target} onChange={(e) => setTarget(e.target.value)} />
          <button onClick={test} disabled={testing}>{testing ? '测试中…' : '测试测绘'}</button>
          {msg && <span className="muted">{msg}</span>}
        </div>
        {sample.length > 0 && <Table cols={['Provider', 'IP', 'Port', 'Service', 'URL', 'Title']} rows={sample} />}
      </div>
    </Card>
  );
}

// UserManagement 用户权限管理（admin 专属卡片）：三角色体系——管理员（全部权限）/
// 操作员（除系统设置外可操作）/ 审计员（除系统设置外只读）；改角色/重置口令即吊销
// 该用户全部会话，强制重新登录生效
function UserManagement() {
  const [users, setUsers] = useState<any[]>([]);
  const [msg, setMsg] = useState('');
  const [nu, setNu] = useState({ username: '', password: '', role: 'operator' });
  const load = () => api.users().then((r: any) => setUsers(Array.isArray(r) ? r : [])).catch((e: any) => setMsg(e.message));
  useEffect(() => { load(); }, []);
  const ROLE_LABEL: Record<string, string> = { admin: '管理员', operator: '操作员', auditor: '审计员', viewer: '只读' };
  const add = async () => {
    setMsg('');
    try { await api.createUser(nu.username.trim(), nu.password, nu.role); setNu({ username: '', password: '', role: 'operator' }); setMsg('已创建'); load(); } catch (e: any) { setMsg(e.message); }
  };
  const changeRole = async (u: string, role: string) => {
    setMsg('');
    try { await api.setUserRole(u, role); setMsg('已修改 ' + u + ' 角色（该用户需重新登录）'); load(); } catch (e: any) { setMsg(e.message); }
  };
  const resetPwd = async (u: string) => {
    const pwd = await askText('重置口令：' + u, '新密码（至少 6 位）');
    if (!pwd) return;
    setMsg('');
    try { await api.resetUserPassword(u, pwd); setMsg('已重置 ' + u + ' 口令（该用户需重新登录）'); } catch (e: any) { setMsg(e.message); }
  };
  const del = async (u: string) => {
    if (!(await askConfirm('确认删除用户 ' + u + ' ？'))) return;
    setMsg('');
    try { await api.deleteUser(u); setMsg('已删除'); load(); } catch (e: any) { setMsg(e.message); }
  };
  return (<Card title="用户权限管理">
    <div className="muted" style={{ marginBottom: 8 }}>管理员=全部权限；操作员=除系统设置外可查看可操作；审计员=除系统设置外只可查看。修改角色/重置口令后该用户的所有登录会话立即失效。</div>
    <div className="toolbar">
      <input placeholder="用户名" style={{ width: 140 }} value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} />
      <input placeholder="密码（至少 6 位）" style={{ width: 180 }} value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} />
      <select value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })}>
        {['admin', 'operator', 'auditor', 'viewer'].map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
      </select>
      <button onClick={add}>创建用户</button>
      {msg && <span className="muted">{msg}</span>}
    </div>
    <Table cols={['id', 'username', 'role', 'created_at']} rows={users}
      actions={(u: any) => (<span>
        <select value={u.role} onChange={(e) => changeRole(u.username, e.target.value)}>
          {['admin', 'operator', 'auditor', 'viewer'].map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
        </select>
        <button onClick={() => resetPwd(u.username)}>重置口令</button>
        <button onClick={() => del(u.username)}>删除</button>
      </span>)} />
  </Card>);
}

// CodeLeakSettings 代码/文档泄露检测配置（0.zone code 检索）：独立卡片与空间测绘分开。
// Key 复用 0.zone 站点查询同一把（代码检索需账户开通对应权限）；保存时先取最新配置再
// 合并本卡片字段，避免覆盖空间测绘卡片同时段的其他改动（同 PanSettings 模式）
function CodeLeakSettings() {
  const [keyId, setKeyId] = useState('');
  const [codePages, setCodePages] = useState(10);
  const [msg, setMsg] = useState('');
  useEffect(() => { api.getMapping().then((r: any) => { const m = r.mapping || {}; setKeyId(m.zerozone_key_id || ''); setCodePages(m.zerozone_code_pages || 10); }).catch(() => undefined); }, []);
  const save = async () => {
    setMsg('');
    try {
      const r = await api.getMapping();
      await api.setMapping({ ...(r.mapping || {}), zerozone_key_id: keyId.trim(), zerozone_code_pages: codePages > 0 ? codePages : 10 });
      setMsg('已保存：代码检索按「翻页上限」逐页拉取，每页消耗一份 0.zone 每日配额');
    } catch (e: any) { setMsg(e.message); }
  };
  return (<Card title="代码/文档泄露检测（0.zone code 检索）"><div className="form">
    <div className="muted" style={{ marginBottom: 10 }}>
      泄露检索页（#leaks）与扫描任务「代码泄露」阶段共用本配置；Key 与空间测绘的 0.zone 站点查询同一把；FOFA/Quake 不参与本功能
    </div>
    <div className="form-row">
      <label>Key ID<input type="password" style={{ width: 220 }} value={keyId} onChange={(e) => setKeyId(e.target.value)} placeholder="zone_key_id（代码检索需开通权限）" /></label>
      <label>代码检索翻页上限<input type="number" style={{ width: 80 }} value={codePages || 10} onChange={(e) => setCodePages(+e.target.value)} /></label>
      <div className="toolbar"><button onClick={save}>保存并生效</button>{msg && <span className="muted">{msg}</span>}</div>
    </div>
  </div></Card>);
}

// 域名一致性校验：任务输入域名为基准，测绘/反查带回的杂域名不入库；纯 IP 任务放行
function DomainConsistencyPanel() { const [enabled, setEnabled] = useState(true); const [roots, setRoots] = useState(''); const [msg, setMsg] = useState('');
  useEffect(() => { api.getDomainConsistency().then((r) => setEnabled(!!r.enabled)).catch(() => undefined); }, []);
  const toggle = async (v: boolean) => { setEnabled(v); try { await api.setDomainConsistency(v); setMsg(v ? '已启用（即时生效）' : '已停用（回到旧行为）'); } catch (e: any) { setMsg(e.message); } };
  const cleanup = async () => {
    const rs = roots.split('\n').map((x: string) => x.trim()).filter(Boolean);
    if (!rs.length) { setMsg('请先填写根域名（每行一个）'); return; }
    if (!(await askConfirm('将删除与这些根域名不一致的全部域名资产及杂域名 Web 资产，确认执行？'))) return;
    try { const r = await api.domainCleanup(rs); setMsg('清理完成：删除域名 ' + (r.deleted_domains || 0) + ' 条、Web 资产 ' + (r.deleted_webs || 0) + ' 条'); } catch (e: any) { setMsg(e.message); }
  };
  return (<Card title="域名一致性校验"><div className="form">
    <div className="toolbar"><label className="inline"><input type="checkbox" checked={enabled} onChange={(e) => toggle(e.target.checked)} />启用（收集到的域名必须与任务输入域名同根，从后往前逐标签比对；纯 IP 任务不受限）</label></div>
    <div className="toolbar"><textarea rows={3} style={{ width: 360 }} placeholder={'存量清理：每行一个根域名'} value={roots} onChange={(e) => setRoots(e.target.value)} />
      <button onClick={cleanup}>按根域名清理存量</button>{msg && <span className="muted">{msg}</span>}</div>
    <p className="hint">生效范围：空间测绘带回的域名与杂域名 vhost 站点、证书透明度收集兜底；拦截明细见任务日志。</p></div></Card>); }

// 运行资源调控（内存/CPU 优化机制）：实时指标轮询 + 软内存上限（系统内存百分比）/ GC 比例 / 并行度热调
function RuntimeCard() { const [snap, setSnap] = useState<any>(null); const [limits, setLimits] = useState<any>({ memory_limit_pct: 0, gc_percent: 0, max_procs: 0 });
  const [msg, setMsg] = useState(''); const dirty = useRef(false);
  const fmtMB = (mb: number) => mb >= 1024 ? (mb / 1024).toFixed(1) + 'GB' : mb + 'MB';
  const refresh = () => api.getRuntime().then((r) => { setSnap(r); if (!dirty.current) setLimits({ memory_limit_pct: r.limits?.memory_limit_pct || 0, gc_percent: r.limits?.gc_percent || 0, max_procs: r.limits?.max_procs || 0 }); }).catch(() => undefined);
  useEffect(() => { refresh(); const t = setInterval(refresh, 5000); return () => clearInterval(t); }, []);
  const save = async () => { setMsg(''); try { const r = await api.setRuntime(limits); dirty.current = false; setSnap(r); setLimits({ memory_limit_pct: r.limits?.memory_limit_pct || 0, gc_percent: r.limits?.gc_percent || 0, max_procs: r.limits?.max_procs || 0 }); setMsg('已生效并保存（重启后保持）'); } catch (e: any) { setMsg(e.message); } };
  const set = (k: string, v: number) => { dirty.current = true; setLimits((l: any) => ({ ...l, [k]: v })); };
  if (!snap) return null;
  const gcAgo = snap.last_gc_unix_nano ? Math.max(0, Math.round((Date.now() - snap.last_gc_unix_nano / 1e6) / 1000)) : null;
  const limitLabel = snap.runtime_memory_limit_mb > 0
    ? `${snap.limits?.memory_limit_pct || 0}%（约 ${fmtMB(snap.runtime_memory_limit_mb)}${snap.total_mem_mb > 0 ? ' / 系统 ' + fmtMB(snap.total_mem_mb) : ''}）`
    : '不限';
  return (<Card title="运行资源（内存 / CPU 优化）"><div className="form">
    <div className="toolbar" style={{ flexWrap: 'wrap', gap: '4px 18px' }}>
      <span className="muted">堆内存 <b>{snap.heap_alloc_mb}MB</b>（使用中 {snap.heap_in_use_mb}MB / 进程申请 {snap.sys_mb}MB）</span>
      <span className="muted">软内存上限 <b>{limitLabel}</b></span>
      <span className="muted">GC <b>{snap.num_gc}</b> 次{gcAgo !== null ? `（上次 ${gcAgo}s 前）` : ''} · GOGC <b>{snap.runtime_gc_percent}</b></span>
      <span className="muted">CPU <b>{snap.max_procs}/{snap.num_cpu}</b> 核可用 · 协程 <b>{snap.goroutines}</b></span>
    </div>
    <div className="form-row">
      <label>软内存上限(%)<NumInput width={100} value={limits.memory_limit_pct || ''} min={0} max={95} deferCommit placeholder="不限" onChange={(v) => set('memory_limit_pct', v)} /></label>
      <label>GC 比例(GOGC)<NumInput width={80} value={limits.gc_percent || ''} min={0} max={10000} deferCommit placeholder="默认100" onChange={(v) => set('gc_percent', v)} /></label>
      <label>并行线程数<NumInput width={70} value={limits.max_procs || ''} min={0} max={1024} deferCommit placeholder="全部核心" onChange={(v) => set('max_procs', v)} /></label>
      <button onClick={save}>应用</button>{msg && <span className={msg.includes('已生效') ? 'ok' : 'err'} style={{ alignSelf: 'center' }}>{msg}</span>}
    </div>
    <p className="hint">内存优化：软内存上限按系统内存百分比配置（0=不限；建议 70 左右，给系统与其他进程留余量；换算结果最低 256MB 以保证检测引擎运转{snap.total_mem_mb > 0 ? `，本机系统内存 ${fmtMB(snap.total_mem_mb)}` : '，本机系统内存未识别，百分比将退回不限'}）。GOGC 调低更省内存、调高更省 CPU（默认 100）。CPU 优化：并行线程数限制后扫描引擎并发随之收敛（0=全部核心；最低 2 核避免探测超时漏检）。三项均为性能调节，不影响检测结果与覆盖。修改即时生效并持久化。</p>
  </div></Card>);
}

function Settings({ pid }: { pid: number }) { const [form, setForm] = useState<any>({}); const [msg, setMsg] = useState<any>(null);
  const [testTarget, setTestTarget] = useState('www.baidu.com:80'); const [testRes, setTestRes] = useState<any>(null);
  const proxyDirty = useRef(false); // 用户正在编辑时暂停轮询回填，避免输入被 5 秒刷新覆盖
  useEffect(() => { api.getProxy().then((r) => setForm(r.proxy)).catch(() => undefined); }, []);
  useEffect(() => { const t = setInterval(() => { if (proxyDirty.current) return; api.getProxy().then((r) => setForm(r.proxy)).catch(() => undefined); }, 5000); return () => clearInterval(t); }, []); // 守护自动切换时勾选态实时跟随
  const save = async () => { setMsg(null); try { const r = await api.setProxy(form); proxyDirty.current = false; setMsg({ ok: true, text: `已生效：${r.status}` }); } catch (ex: any) { setMsg({ ok: false, text: ex.message }); } };
  const test = async () => { setTestRes({ loading: true }); setTestRes(await api.testProxy(form, testTarget)); };
  const set = (k: string, v: any) => { proxyDirty.current = true; setForm((f: any) => ({ ...f, [k]: v })); };
  const [healthCfg, setHealthCfg] = useState<any>({ interval_sec: 60 }); const [healthState, setHealthState] = useState<any>(null);
  useEffect(() => { api.getProxyHealth().then((r) => { setHealthCfg({ interval_sec: r.interval_sec || 60, target: r.target || '' }); setHealthState(r.state); }).catch(() => undefined); }, []);
  const saveHealth = async (v: number) => { try { const r = await api.setProxyHealth({ interval_sec: v }); setHealthState(r.state); } catch (e: any) { setMsg({ ok: false, text: '检测间隔保存失败: ' + e.message }); } };
  const saveHealthTarget = async (t: string) => { try { await api.setProxyHealth({ target: t }); } catch (e: any) { setMsg({ ok: false, text: '探测目标保存失败: ' + e.message }); } };
  const toggleHealth = async (v: boolean) => { try { const r = await api.setProxyHealth({ enabled: v }); setHealthState(r.state); } catch (e: any) { setMsg({ ok: false, text: '守护开关设置失败: ' + e.message }); } };
  const [aiCfg, setAiCfg] = useState<any>({}); const [aiMsg, setAiMsg] = useState('');
  useEffect(() => { api.getAIConfig().then(setAiCfg).catch(() => undefined); }, []);
  const [aiModels, setAiModels] = useState<string[]>([]);
  const [aiLoadingModels, setAiLoadingModels] = useState(false);
  const [aiModelOpen, setAiModelOpen] = useState(false); // 模型下拉展开
  const saveAI = async () => { try { await api.setAIConfig(aiCfg); setAiMsg('已保存'); setAiCfg(await api.getAIConfig()); } catch (e: any) { setAiMsg(e.message); } };
  const fetchModels = async () => {
    setAiLoadingModels(true); setAiMsg(''); setAiModelOpen(false);
    try {
      const r = await api.aiModels(aiCfg.base_url, aiCfg.api_key);
      setAiModels(r.models || []);
      if ((r.models || []).length === 0) { setAiMsg('API 返回 0 个模型'); } else { setAiModelOpen(true); }
    } catch (e: any) { setAiMsg('获取失败: ' + e.message); }
    finally { setAiLoadingModels(false); }
  };
  const [wlText, setWlText] = useState(''); const [wlMsg, setWlMsg] = useState('');
  useEffect(() => { api.getWhitelist().then((w: any) => setWlText((w.items || []).join('\n'))).catch(() => undefined); }, []);
  const saveWL = async () => { const items = wlText.split('\n').map((x: any) => x.trim()).filter((x: any) => x !== '');
    try { const r = await api.setWhitelist(items); setWlText((r.items || []).join('\n')); setWlMsg('已保存'); } catch (ex: any) { setWlMsg(ex.message); } };
  const [pw, setPw] = useState({ old: '', neu: '', confirm: '' }); const [pwMsg, setPwMsg] = useState<any>(null);
  const submitPw = async () => {
    setPwMsg(null);
    if (pw.neu.length < 6) { setPwMsg({ ok: false, text: '新密码至少 6 位' }); return; }
    if (pw.neu !== pw.confirm) { setPwMsg({ ok: false, text: '两次输入的新密码不一致' }); return; }
    try {
      await api.changePassword(pw.old, pw.neu);
      setPw({ old: '', neu: '', confirm: '' });
      setPwMsg({ ok: true, text: '密码已修改；其他登录会话已注销，当前会话保持有效' });
    } catch (ex: any) { setPwMsg({ ok: false, text: ex.message }); }
  };
  return (<div>
    <RuntimeCard />
    <MappingSettings />
    <CodeLeakSettings />
    <UserManagement />
    <CustomPortsSettings />
    <PanSettings />
    <Card title="AI 研判配置（OpenAI 兼容）"><div className="form">
      <div className="toolbar"><label className="inline"><input type="checkbox" checked={!!aiCfg.enabled} onChange={(e) => setAiCfg({ ...aiCfg, enabled: e.target.checked })} />启用 AI</label>
        <label>Provider<select value={aiCfg.provider || 'openai'} onChange={(e) => { const prov = e.target.value;
          const def: any = { openai: { base_url: 'https://api.openai.com/v1', model: 'gpt-4o-mini' }, deepseek: { base_url: 'https://api.deepseek.com/v1', model: 'deepseek-chat' }, qwen: { base_url: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-plus' }, ollama: { base_url: 'http://localhost:11434/v1', model: 'llama3' } };
          setAiCfg({ ...aiCfg, provider: prov, ...(def[prov] || {}) }); }}>
          <option value="openai">OpenAI</option><option value="deepseek">DeepSeek</option><option value="qwen">通义千问</option><option value="ollama">Ollama</option><option value="custom">自定义</option></select></label></div>
      <div className="form-row">
        <label>API 地址<input style={{ width: 280 }} value={aiCfg.base_url || ''} onChange={(e) => setAiCfg({ ...aiCfg, base_url: e.target.value })} /></label>
        <label>模型
            <span style={{ position: 'relative', display: 'inline-block' }}>
              <input style={{ width: 160 }} placeholder="点击获取" value={aiCfg.model || ''} onChange={(e) => setAiCfg({ ...aiCfg, model: e.target.value })} />
              {aiModels.length > 0 && <button type="button" onClick={() => setAiModelOpen(!aiModelOpen)} style={{ fontSize: 10, padding: '6px 4px', marginLeft: 2, verticalAlign: 'top' }}>▼</button>}
              {aiModelOpen && aiModels.length > 0 && (<div style={{ position: 'absolute', top: '100%', left: 0, zIndex: 30, background: 'var(--panel)', border: '1px solid var(--border-hover)', borderRadius: 'var(--radius-xs)', maxHeight: 220, overflowY: 'auto', minWidth: 200, boxShadow: 'var(--shadow-md)' }}>
                {aiModels.map((m: string) => (<div key={m} onMouseDown={() => { setAiCfg({ ...aiCfg, model: m }); setAiModelOpen(false); }} style={{ padding: '5px 10px', cursor: 'pointer', color: m === aiCfg.model ? 'var(--accent)' : 'var(--text)', whiteSpace: 'nowrap' }}>{m}</div>))}
              </div>)}
            </span>
            <button type="button" onClick={fetchModels} disabled={aiLoadingModels} style={{ marginTop: 4, fontSize: 12, padding: '2px 8px' }}>{aiLoadingModels ? '获取中…' : '获取模型列表'}</button>
          </label>
        <label>API Key<input type="password" style={{ width: 280 }} value={aiCfg.api_key || ''} onChange={(e) => setAiCfg({ ...aiCfg, api_key: e.target.value })} /></label>
        <label>超时(秒)<input type="number" style={{ width: 60 }} value={aiCfg.timeout_sec || 30} onChange={(e) => setAiCfg({ ...aiCfg, timeout_sec: +e.target.value })} /></label></div>
      <div className="toolbar" style={{ marginTop: 8 }}>
          <label className="inline">
            <input type="checkbox" checked={!!aiCfg.auto_analyze} onChange={(e) => setAiCfg({ ...aiCfg, auto_analyze: e.target.checked })} />
            <b>AI 自动研判</b>（扫描完成后自动对新检出漏洞做 AI 研判并标记）
          </label>
          <label>最低研判等级
            <select value={aiCfg.auto_min_severity || 'low'} onChange={(e) => setAiCfg({ ...aiCfg, auto_min_severity: e.target.value })}>
              <option value="critical">仅严重</option>
              <option value="high">高危及以上</option>
              <option value="medium">中危及以上</option>
              <option value="low">低危及以上</option>
              <option value="info">全部</option>
            </select>
          </label>
        </div>
        <div className="toolbar"><button onClick={saveAI}>保存</button>{aiMsg && <span className="muted">{aiMsg}</span>}</div></div></Card>
    <DomainConsistencyPanel />
    <Card title="资产白名单（跳过漏洞扫描）"><div className="form">
      <textarea rows={5} placeholder={'每行一项：192.168.1.10 / 10.0.0.0/8 / example.com'} value={wlText} onChange={(e) => setWlText(e.target.value)} />
      <div className="toolbar"><button onClick={saveWL}>保存白名单</button>{wlMsg && <span className="muted">{wlMsg}</span>}</div></div></Card>
    <Card title="全局出站代理"><div className="form">
      <div className="form-row"><label className="inline"><input type="checkbox" checked={!!form.enable} onChange={(e) => set('enable', e.target.checked)} />启用代理</label>
        <label>协议<select value={form.type || 'http'} onChange={(e) => set('type', e.target.value)}><option value="http">HTTP</option><option value="socks5">SOCKS5</option></select></label>
        <label>地址<input value={form.host || ''} onChange={(e) => set('host', e.target.value)} /></label>
        <label>端口<input type="number" value={form.port || ''} onChange={(e) => set('port', +e.target.value)} /></label>
        <label>用户名<input value={form.username || ''} onChange={(e) => set('username', e.target.value)} /></label>
        <label>密码<input type="password" value={form.password || ''} onChange={(e) => set('password', e.target.value)} /></label>
        <label className="inline"><input type="checkbox" checked={!!healthState?.active} onChange={(e) => toggleHealth(e.target.checked)} />连通性守护</label>
        <label>探测目标<input defaultValue="" placeholder={healthCfg.target || 'www.baidu.com:80'} style={{ width: 160 }} onBlur={(e) => saveHealthTarget(e.target.value.trim())} /></label>
        <label>检测间隔(秒)<NumInput width={70} value={healthCfg.interval_sec || 60} min={10} max={86400} onChange={(v) => { setHealthCfg({ ...healthCfg, interval_sec: v }); if (v >= 10) saveHealth(v); }} /></label>
        {healthState && (<span className={healthState.last === 'ok' ? 'ok' : healthState.last === 'fail' ? 'err' : 'muted'}>
          守护{healthState.active ? '运行中' : '未激活'} · 上次检测{healthState.last === 'ok' ? '正常' : healthState.last === 'fail' ? '异常（已切直连，检测继续）' : '-'} {healthState.last_at || ''}</span>)}</div>
      <div className="toolbar"><button onClick={save}>保存并生效</button>
        <input placeholder="测试目标" value={testTarget} onChange={(e) => setTestTarget(e.target.value)} /><button onClick={test}>测试</button>
        {testRes && (testRes.loading ? <span className="muted">测试中…</span> : <span className={testRes.ok ? 'ok' : 'err'}>{testRes.ok ? `连通 ${testRes.latency_ms}ms` : testRes.error}</span>)}</div>
      {msg && <div className={msg.ok ? 'ok' : 'err'}>{msg.text}</div>}</div></Card>
    <Card title="账号安全（修改密码）"><div className="form">
      <div className="form-row">
        <label>当前密码<input type="password" style={{ width: 200 }} value={pw.old} onChange={(e) => setPw({ ...pw, old: e.target.value })} /></label>
        <label>新密码（至少 6 位）<input type="password" style={{ width: 200 }} value={pw.neu} onChange={(e) => setPw({ ...pw, neu: e.target.value })} /></label>
        <label>确认新密码<input type="password" style={{ width: 200 }} value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} /></label>
      </div>
      <div className="toolbar"><button onClick={submitPw}>修改密码</button>{pwMsg && <span className={pwMsg.ok ? 'ok' : 'err'} style={{ marginTop: 0 }}>{pwMsg.text}</span>}</div>
      <p className="hint">修改成功后其他设备的登录会话将被注销，当前会话不受影响。</p></div></Card>
    {/* 资产导入（原独立导航页，移入系统设置；#import 直达路由保留兼容旧书签；导入数据按项目归档） */}
    {pid > 0 ? <ImportPanel pid={pid} /> : <Card title="资产导入"><p className="hint">资产导入按项目归档，请先创建/选择项目。</p></Card>}
    {/* 漏洞规则库管理（原独立导航页，移入系统设置；#rules 直达路由保留兼容旧书签） */}
    <VulnRules />
    </div>); }

// 订阅词库管理弹窗：词条（分页/搜索/来源/新增/删除）+ 排除清单（查看/恢复）
function SensWordsModal({ onClose, onEffective }: { onClose: () => void; onEffective: (n: number) => void }) {
  const PS = 100;
  const [tab, setTab] = useState<'words' | 'excluded'>('words');
  const [q, setQ] = useState(''); const [pg, setPg] = useState(0);
  const [d, setD] = useState<any>({ items: [], total: 0, pull: 0, custom: 0, excluded: 0, effective: 0 });
  const [ex, setEx] = useState<any>({ items: [], excluded: 0 });
  const [sel, setSel] = useState<Set<string>>(new Set()); const [addTxt, setAddTxt] = useState(''); const [msg, setMsg] = useState('');
  const load = () => { api.sensSubWords(q, pg * PS).then((r) => { setD(r); setSel(new Set()); }).catch(() => undefined); };
  const loadEx = () => { api.sensSubExcludes(q).then(setEx).catch(() => undefined); };
  useEffect(() => { const t = setTimeout(() => { if (tab === 'words') { load(); } else { loadEx(); } }, q ? 300 : 0); return () => clearTimeout(t); }, [q, pg, tab]);
  useEffect(() => { onEffective(d.effective); }, [d.effective]); // 清空后 0 也要同步外层计数
  const pages = Math.max(1, Math.ceil(d.total / PS));
  const toggle = (w: string) => { const n = new Set(sel); if (n.has(w)) { n.delete(w); } else { n.add(w); } setSel(n); };
  const doAdd = async () => {
    const ws = addTxt.split(/[,，;；\n\s]+/).map((x: string) => x.trim()).filter(Boolean);
    if (!ws.length) return;
    try { const r = await api.sensSubWordsAdd(ws); setMsg(`已新增 ${r.added} 个词条`); setAddTxt(''); load(); } catch (e: any) { setMsg(e.message); }
  };
  const doDel = async (ws: string[]) => {
    if (!ws.length) return;
    try { const r = await api.sensSubWordsDel(ws); setMsg(`已删除 ${r.removed} 个词条（记入排除清单）`); load(); } catch (e: any) { setMsg(e.message); }
  };
  const doRestore = async (ws: string[]) => {
    if (!ws.length) return;
    try { const r = await api.sensSubExcludesRestore(ws); setMsg(`已恢复 ${r.restored} 个词条`); loadEx(); load(); } catch (e: any) { setMsg(e.message); }
  };
  const doClear = async () => {
    if (!(await askConfirm(`清空词库将移除全部 ${d.effective} 个词条（拉取 + 手工），排除清单保留。清空后词库为空，可调整订阅文件后「立即更新」重新拉取。确定清空？`))) return;
    try { const r = await api.sensSubWordsClear(); setMsg(`已清空 ${r.cleared} 个词条`); load(); loadEx(); } catch (e: any) { setMsg(e.message); }
  };
  const allSel = (d.items || []).length > 0 && sel.size === (d.items || []).length;
  return (<div className="modal"><div className="modal-body" style={{ maxWidth: 720 }}>
    <div className="modal-head"><h3>管理订阅词库</h3><button onClick={onClose}>关闭</button></div>
    <div className="toolbar">
      <button className={tab === 'words' ? 'active' : ''} onClick={() => { setTab('words'); setQ(''); setPg(0); }}>词条（{d.effective}）</button>
      <button className={tab === 'excluded' ? 'active' : ''} onClick={() => { setTab('excluded'); setQ(''); }}>排除清单（{d.excluded}）</button>
      <input className="search" placeholder={tab === 'words' ? '搜索词条…' : '搜索排除词条…'} value={q} onChange={(e) => { setQ(e.target.value); setPg(0); }} />
      <span className="muted">生效 {d.effective} · 拉取 {d.pull} · 手工 {d.custom} · 排除 {d.excluded}</span>
      <button disabled={!d.effective} onClick={doClear} title="清空拉取与手工词表（排除清单保留）">清空词库</button>
    </div>
    {tab === 'words' && (<>
      <div className="toolbar">
        <input className="search" style={{ maxWidth: 320 }} placeholder="新增词条（空格/逗号/换行分隔，支持批量）" value={addTxt} onChange={(e) => setAddTxt(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') { doAdd(); } }} />
        <button onClick={doAdd}>新增</button>
        <button disabled={!sel.size} onClick={() => doDel([...sel])}>删除所选（{sel.size}）</button>
        {msg && <span className="muted">{msg}</span>}
      </div>
      <div style={{ maxHeight: '38vh', overflowY: 'auto' }}><table className="tbl"><thead><tr>
        <th style={{ width: 30 }}><input type="checkbox" checked={allSel} onChange={(e) => setSel(e.target.checked ? new Set((d.items || []).map((x: any) => x.word)) : new Set())} /></th>
        <th>词条</th><th style={{ width: 120 }}>词库</th><th style={{ width: 56 }}>来源</th><th style={{ width: 64, textAlign: 'right' }}>操作</th></tr></thead>
        <tbody>{(d.items || []).map((x: any) => (<tr key={x.word}>
          <td><input type="checkbox" checked={sel.has(x.word)} onChange={() => toggle(x.word)} /></td>
          <td style={{ wordBreak: 'break-all' }}>{x.word}</td>
          <td className="muted" style={{ wordBreak: 'break-all' }} title={x.file || (x.origin === 'custom' ? '手动添加' : '未知（重新拉取词库后显示）')}>{x.file || (x.origin === 'custom' ? '—' : '未知')}</td>
          <td className="muted">{x.origin === 'custom' ? '手工' : '拉取'}</td>
          <td className="row-act"><button onClick={() => doDel([x.word])}>删除</button></td>
        </tr>))}</tbody></table></div>
      <div className="toolbar" style={{ marginTop: 6 }}>
        <button disabled={pg === 0} onClick={() => setPg(pg - 1)}>上一页</button>
        <span className="muted">第 {pg + 1} / {pages} 页 · 匹配 {d.total} 词</span>
        <button disabled={pg + 1 >= pages} onClick={() => setPg(pg + 1)}>下一页</button>
      </div>
      <div className="muted" style={{ marginTop: 6 }}>删除的词条记入排除清单，订阅更新不会拉回；手工新增的词条在订阅更新后保留；生效词表 = 拉取 + 手工 − 排除。</div>
    </>)}
    {tab === 'excluded' && (<>
      <div className="toolbar">
        <button disabled={!(ex.items || []).length} onClick={() => doRestore((ex.items || []).slice())}>全部恢复</button>
        {msg && <span className="muted">{msg}</span>}
        <span className="muted">被删除的词条在此列出；恢复后立即回到生效词表（来源为拉取的词若上游仍存在，后续更新会继续保留）</span>
      </div>
      <div style={{ maxHeight: '42vh', overflowY: 'auto' }}><table className="tbl"><thead><tr>
        <th>排除词条</th><th style={{ width: 64, textAlign: 'right' }}>操作</th></tr></thead>
        <tbody>{(ex.items || []).map((w: string) => (<tr key={w}>
          <td style={{ wordBreak: 'break-all' }}>{w}</td>
          <td className="row-act"><button onClick={() => doRestore([w])}>恢复</button></td>
        </tr>))}
        {!(ex.items || []).length && (<tr><td colSpan={2} className="muted" style={{ textAlign: 'center', padding: 16 }}>排除清单为空</td></tr>)}</tbody></table></div>
    </>)}
  </div></div>);
}

// WIH JS 敏感信息检测（Web Info Hunter）：规则管理与单目标即时检测，规则集默认移植自 WIHscan（MIT）
function WihPanel() { const [cfg, setCfg] = useState<any>(null); const [msg, setMsg] = useState<any>(null);
  const [target, setTarget] = useState(''); const [res, setRes] = useState<any>(null);
  const [dlg, setDlg] = useState<any>(null); // 规则表单弹窗 {} 新增 / {edit: rule} 编辑
  useEffect(() => { api.getWihSettings().then(setCfg).catch(() => undefined); }, []);
  const save = async (c: any) => { try { const r = await api.setWihSettings(c); setCfg(r); setMsg({ ok: true, text: '已保存并即时生效' }); } catch (e: any) { setMsg({ ok: false, text: e.message }); } };
  const toggleRule = (id: string, en: boolean) => save({ ...cfg, rules: cfg.rules.map((r: any) => (r.id === id ? { ...r, enabled: en } : r)) });
  const delRule = async (r: any) => { if (await askConfirm('删除规则 ' + r.id + ' ？')) save({ ...cfg, rules: cfg.rules.filter((x: any) => x.id !== r.id) }); };
  // 表单保存：新增 ID 重复即拒绝；编辑按 ID 原位替换（ID 为唯一键不可改）
  const saveRule = (rule: any, isNew: boolean) => {
    if (isNew && cfg.rules.some((x: any) => x.id === rule.id)) return 'ID 已存在：' + rule.id;
    const rules = isNew ? [...cfg.rules, rule] : cfg.rules.map((x: any) => (x.id === rule.id ? rule : x));
    save({ ...cfg, rules });
    return null;
  };
  const runTest = async () => { if (!target.trim()) return; setRes({ loading: true }); try { setRes(await api.testWih(target.trim())); } catch (e: any) { setRes({ error: e.message }); } };
  if (!cfg) return null;
  return (<Card title="敏感信息检测"><div className="toolbar">
    <label className="inline"><input type="checkbox" checked={!!cfg.enabled_in_scan} onChange={(e) => setCfg({ ...cfg, enabled_in_scan: e.target.checked })} />扫描时执行（随勾选"弱点检测"的任务）</label>
    <label>每站点 JS 上限（0=无限制）<NumInput width={80} value={cfg.max_js_per_site || ''} min={0} placeholder="无上限" onChange={(v) => setCfg({ ...cfg, max_js_per_site: v })} /></label>
    <button onClick={() => save(cfg)}>保存</button>
    <button onClick={() => setDlg({})}>＋ 规则</button>
    <span className="muted">共 {cfg.rules.length} 条 · 启用 {cfg.rules.filter((r: any) => r.enabled).length} 条</span>
    {msg && <span className={msg.ok ? 'ok' : 'err'}>{msg.text}</span>}</div>
    <div className="toolbar">
      <input className="search" placeholder="即时检测：页面或 JS 的 URL" value={target} onChange={(e) => setTarget(e.target.value)} />
      <button onClick={runTest}>检测</button>
      {res?.loading && <span className="muted">检测中…</span>}
      {res?.error && <span className="err">{res.error}</span>}
      {res?.hits && <span className={res.hits.length ? 'ok' : 'muted'}>{res.hits.length ? '命中 ' + res.hits.length + ' 条' : '未发现敏感信息'}</span>}</div>
    {res?.hits && res.hits.length > 0 && (<table className="tbl"><thead><tr><th>等级</th><th>名称</th><th>命中内容</th></tr></thead>
      <tbody>{res.hits.map((h: any, i: number) => (<tr key={i}><td><SevTag sev={h.severity} /></td><td>{h.name}</td><td style={{ maxWidth: 480, wordBreak: 'break-all' }}>{h.match}</td></tr>))}</tbody></table>)}
    <table className="tbl"><thead><tr><th>id</th><th>名称</th><th>等级</th><th>正则</th><th>启用</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
      <tbody>{cfg.rules.map((r: any) => (<tr key={r.id}>
        <td>{r.id}</td><td>{r.name}</td><td><SevTag sev={r.severity || 'info'} /></td>
        <td style={{ maxWidth: 420, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={r.pattern}>{r.pattern}</td>
        <td><input type="checkbox" checked={r.enabled} onChange={(e) => toggleRule(r.id, e.target.checked)} /></td>
        <td className="row-act"><button onClick={() => setDlg({ edit: r })}>编辑</button> <button onClick={() => delRule(r)}>删除</button></td>
      </tr>))}</tbody></table>
    <div className="muted" style={{ marginTop: 6 }}>扫描时随"弱点检测"阶段执行：对站点首页与引用 JS（限额内）做规则匹配，命中归入弱点管理（类型：敏感信息）；未勾选弱点检测的任务不执行。</div>
    {dlg && <WihRuleModal init={dlg} idTaken={(id: string) => !!(cfg.rules || []).some((x: any) => x.id === id)} onClose={() => setDlg(null)} onSave={(rule: any, isNew: boolean) => saveRule(rule, isNew)} />}
  </Card>); }

// 敏感信息自定义规则表单：ID/名称/等级/正则内容（新增与编辑共用；编辑时 ID 锁定不可改）
function WihRuleModal({ init, idTaken, onClose, onSave }: { init: { edit?: any }; idTaken: (id: string) => boolean; onClose: () => void; onSave: (rule: any, isNew: boolean) => string | null }) {
  const e = init.edit;
  const [f, setF] = useState<any>(e ? { ...e } : { id: '', name: '', severity: 'info', pattern: '', enabled: true });
  const [msg, setMsg] = useState('');
  const set = (k: string) => (ev: any) => setF((p: any) => ({ ...p, [k]: ev.target.value }));
  const save = () => {
    const id = (f.id || '').trim(), pattern = (f.pattern || '').trim();
    // ID 是唯一键：新增执行格式校验（字母/数字/下划线/中划线）；编辑时 ID 锁定不可改、
    // 不做格式校验——历史规则 ID 可能含中文，校验会导致无法保存（曾致编辑功能不可用）
    if (!id) { setMsg('ID 必填'); return; }
    if (!e && !/^[A-Za-z0-9_-]+$/.test(id)) { setMsg('ID 仅限字母/数字/下划线/中划线'); return; }
    if (!e && idTaken(id)) { setMsg('ID 已存在：' + id); return; }
    if (!pattern) { setMsg('正则内容必填'); return; }
    const err = onSave({ ...f, id, pattern, name: (f.name || '').trim() || id }, !e);
    if (err) { setMsg(err); return; }
    onClose();
  };
  return (<div className="modal" onClick={onClose}><div className="modal-body" onClick={(ev) => ev.stopPropagation()}>
    <div className="modal-head"><h3>{e ? '编辑规则（' + e.id + '）' : '新增敏感信息规则'}</h3><button onClick={onClose}>关闭</button></div>
    <div className="form">
      <div className="form-row"><label>{e ? 'ID（唯一标识，不可修改）' : 'ID（唯一标识，仅限字母/数字/下划线/中划线）'}</label>
        <input placeholder="如 my_ak" value={f.id} onChange={set('id')} disabled={!!e} /></div>
      <div className="form-row"><label>名称（命中详情与 AI 研判展示用，留空取 ID）</label>
        <input placeholder="如 自定义云密钥" value={f.name || ''} onChange={set('name')} /></div>
      <div className="form-row"><label>等级（命中的弱点风险等级）</label>
        <select value={f.severity || 'info'} onChange={set('severity')}>
          <option value="critical">严重</option>
          <option value="high">高危</option>
          <option value="medium">中危</option>
          <option value="low">低危</option>
          <option value="info">信息</option>
        </select></div>
      <div className="form-row"><label>正则内容（Go regexp2 语法；保存后可用下方"即时检测"验证）</label>
        <textarea rows={4} placeholder={'如 \\bLTAI[A-Za-z\\d]{12,30}\\b'} value={f.pattern || ''} onChange={set('pattern')} /></div>
      {msg && <span className="err">{msg}</span>}
      <div className="toolbar"><button onClick={save}>保存</button><button onClick={onClose}>取消</button></div>
      <p className="hint">保存后整表写入并即时生效；新增规则默认启用（可在列表勾选开关）。</p>
    </div></div></div>);
}

function VulnRules() { const [data, setData] = useState<any>({ items: [], total: 0 }); const [stats, setStats] = useState<any>(null);
  const [mirrorCustomUI, setMirrorCustomUI] = useState(false); // 下拉切到"自定义"时展示自定义输入框（未保存前不影响生效值）
  const [filters, setFilters] = useState({ source: '', severity: '', enabled: '', supported: '', q: '' });
  const [pg, setPg] = useState(1);
  const [pSize, setPSize] = usePageSize();
  const setF = (patch: any) => { setFilters({ ...filters, ...patch }); setPg(1); };
  const [settings, setSettings] = useState<any>({ enabled_in_scan: false, max_per_target: 20 });
  const [detail, setDetail] = useState<any>(null);
  const [testTarget, setTestTarget] = useState('http://127.0.0.1:8080'); const [testRes, setTestRes] = useState<any>(null);
  const [sources, setSources] = useState<any>({ config: { sources: [] }, updating: false, log: [] });
  const [newURL, setNewURL] = useState(''); const [srcMsg, setSrcMsg] = useState('');
  const [watcher, setWatcher] = useState<any>(null);
  const [poc, setPoc] = useState<any>({ path: '', entries: [] }); const [pocMsg, setPocMsg] = useState<any>(null);
  const dirInputRef = useRef<HTMLInputElement>(null);
  const refresh = () => { const p = new URLSearchParams(Object.entries(filters).filter(([, v]) => v !== '') as any); p.set('limit', String(pSize)); p.set('offset', String((pg - 1) * pSize)); api.vulnRules(p.toString()).then((d) => { setData(d); if (!(d.items || []).length && pg > 1) setPg(pg - 1); }).catch(() => undefined); api.vulnRuleStats().then(setStats).catch(() => undefined); };
  useEffect(refresh, [filters.source, filters.severity, filters.enabled, filters.supported, filters.q, pg, pSize]);
  useEffect(() => { api.getRuleSettings().then(setSettings).catch(() => undefined); }, []);
  useEffect(() => { if (dirInputRef.current) { dirInputRef.current.setAttribute('webkitdirectory', ''); dirInputRef.current.setAttribute('directory', ''); } }, []);
  const refreshWatcher = () => api.getWatcher().then(setWatcher).catch(() => undefined);
  useEffect(() => { refreshWatcher(); const t = setInterval(refreshWatcher, 5000); return () => clearInterval(t); }, []);
  const refreshSources = () => api.getRuleSources().then(setSources).catch(() => undefined);
  useEffect(() => { refreshSources(); }, []);
  const refreshPoc = (path: string) => api.pocFiles(path).then(setPoc).catch((e: any) => setPocMsg({ ok: false, text: e.message }));
  useEffect(() => { refreshPoc(''); }, []);
  const uploadPocFiles = async (files: File[]) => { const yamls = files.filter((f) => /\.(yml|yaml)$/i.test(f.name)); if (!yamls.length) return;
    let ok = 0, fail = 0; for (const f of yamls) { let rel = ((f as any).webkitRelativePath as string) || f.name;
      if (rel.includes('/')) rel = rel.split('/').slice(1).join('/'); if (!rel) rel = f.name;
      try { await api.pocSave((poc.path ? poc.path + '/' : '') + rel, await f.text()); ok++; } catch { fail++; } }
    setPocMsg({ ok: fail === 0, text: `成功 ${ok}，失败 ${fail}` }); refreshPoc(poc.path); };
  const saveSettings = async () => { try { await api.setRuleSettings(settings); } catch (e: any) { alert(e.message); } };
  const toggle = async (id: number, en: boolean) => { await api.toggleVulnRule(id, en); refresh(); };
  // 按风险等级批量启停：勾选等级组合 → 一次性更新命中规则
  const [bulkSev, setBulkSev] = useState<string[]>([]);
  const [bulkMsg, setBulkMsg] = useState('');
  const bulkToggle = async (enabled: boolean) => {
    if (!bulkSev.length) { setBulkMsg('请先勾选等级'); return; }
    if (!(await askConfirm(`确认${enabled ? '启用' : '停用'}等级为 ${bulkSev.join('/')} 的全部规则？`))) return;
    setBulkMsg('');
    try { const r = await api.bulkToggleVulnRules(bulkSev, enabled); setBulkMsg(`已${enabled ? '启用' : '停用'} ${r.updated} 条`); refresh(); } catch (e: any) { setBulkMsg(e.message); }
  };
  const del = async (id: number) => { if (await askConfirm('删除该规则？')) { await api.deleteVulnRule(id); refresh(); } };
  const showDetail = async (id: number) => setDetail(await api.getVulnRule(id));
  const runTest = async (id: number) => { setTestRes({ loading: true }); setTestRes(await api.testVulnRule(id, testTarget)); };
  const applySources = async (cfg: any, msg: string) => { try { const r = await api.setRuleSources(cfg); setSources({ ...sources, config: r.config }); setSrcMsg(msg); } catch (ex: any) { setSrcMsg(ex.message); refreshSources(); } };
  const clearAll = async () => { if (await askConfirm("清空全部 " + (stats?.total || 0) + " 条规则？")) { const r = await api.clearVulnRules(); setPocMsg({ ok: true, text: '已清空 ' + (r.deleted ?? 0) + ' 条' }); refresh(); } };
  return (<div>
    <Card title="规则执行设置"><div className="toolbar">
      <label className="inline"><input type="checkbox" checked={!!settings.enabled_in_scan} onChange={(e) => setSettings({ ...settings, enabled_in_scan: e.target.checked })} />深度扫描时执行规则</label>
      <label>每目标最大规则数（0=全部）<input type="number" style={{ width: 80 }} value={settings.max_per_target} onChange={(e) => setSettings({ ...settings, max_per_target: +e.target.value })} /></label>
      <button onClick={saveSettings}>保存</button>
      {stats && <span className="muted">共 {stats.total} · 可执行 {stats.supported} · 启用 {stats.enabled}</span>}
      <button style={{ marginLeft: 'auto' }} onClick={clearAll}>全部删除</button></div></Card>
    <Card title="模板源更新"><div className="toolbar">
      <input className="search" placeholder="GitHub 仓库 URL" value={newURL} onChange={(e) => setNewURL(e.target.value)} /><button onClick={() => { if (newURL.trim()) { applySources({ ...sources.config, sources: [...(sources.config?.sources || []), { url: newURL.trim(), enabled: true }] }, '已添加'); setNewURL(''); } }}>添加源</button>
      <label className="inline"><input type="checkbox" checked={!!sources.config?.auto_daily} onChange={(e) => applySources({ ...sources.config, auto_daily: e.target.checked }, '已更新')} />每日自动更新</label>
      <label>更新时间(HH:MM)<input type="text" placeholder="02:00" style={{ width: 90 }} value={sources.config?.auto_time || '02:00'}
        onChange={(e) => { const t = e.target.value.trim(); setSources({ ...sources, config: { ...sources.config, auto_time: e.target.value } }); if (/^([01]?[0-9]|2[0-3]):[0-5][0-9]$/.test(t)) applySources({ ...sources.config, auto_time: t }, '已设 ' + t); }} /></label>
      <label className="inline"><input type="checkbox" checked={!!sources.config?.mirror}
        onChange={(e) => applySources({ ...sources.config, mirror: e.target.checked ? (sources.config?.mirror || 'https://ghproxy.com') : '' }, e.target.checked ? '已启用镜像加速' : '已停用镜像（直连）')} />镜像加速</label>
      <label>镜像前缀
        <select value={['https://ghproxy.com', 'https://ghfast.top', 'https://gh-proxy.com', 'https://mirror.ghproxy.com'].includes(sources.config?.mirror) && !mirrorCustomUI ? sources.config.mirror : 'custom'}
          onChange={(e) => { if (e.target.value === 'custom') { setMirrorCustomUI(true); } else { setMirrorCustomUI(false); applySources({ ...sources.config, mirror: e.target.value }, '已切换 ' + e.target.value.replace('https://', '')); } }}>
          <option value="https://ghproxy.com">ghproxy.com</option>
          <option value="https://ghfast.top">ghfast.top</option>
          <option value="https://gh-proxy.com">gh-proxy.com</option>
          <option value="https://mirror.ghproxy.com">mirror.ghproxy.com</option>
          <option value="custom">自定义</option>
        </select></label>
      {(mirrorCustomUI || (!['https://ghproxy.com', 'https://ghfast.top', 'https://gh-proxy.com', 'https://mirror.ghproxy.com'].includes(sources.config?.mirror) && sources.config?.mirror)) && (<label>自定义地址<input type="text" placeholder="https://your-mirror.example.com" style={{ width: 220 }}
        value={sources.config?.mirror && !['https://ghproxy.com', 'https://ghfast.top', 'https://gh-proxy.com', 'https://mirror.ghproxy.com'].includes(sources.config.mirror) ? sources.config.mirror : ''}
        onChange={(e) => { setMirrorCustomUI(true); setSources({ ...sources, config: { ...sources.config, mirror: e.target.value } }); }}
        onBlur={(e) => { const v = e.target.value.trim(); if (v) { applySources({ ...sources, config: { ...sources.config, mirror: v } }, '已保存自定义镜像'); } else { setMirrorCustomUI(false); } }} /></label>)}
      <button onClick={async () => { try { const r = await api.updateRuleSources(); if (r.started) { setSrcMsg('更新已开始'); refreshSources(); } } catch (ex: any) { setSrcMsg(ex.message); } }} disabled={sources.updating}>{sources.updating ? '更新中…' : '立即更新'}</button>
      {srcMsg && <span className="muted">{srcMsg}</span>}</div>
      <Table cols={['url', 'enabled', 'last_update', 'last_result']} rows={sources.config?.sources || []}
        actions={(x: any) => { const idx = (sources.config?.sources || []).findIndex((y: any) => y.url === x.url);
          return (<span><button onClick={() => applySources({ ...sources.config, sources: sources.config.sources.map((s2: any, j: number) => j === idx ? { ...s2, enabled: !s2.enabled } : s2) }, '已更新')}>{x.enabled ? '停用' : '启用'}</button>
            <button onClick={async () => { if (await askConfirm('删除 ' + x.url + '？')) applySources({ ...sources.config, sources: sources.config.sources.filter((_: any, j: number) => j !== idx) }, '已删除'); }}>删除</button></span>); }} />
      {sources.updating && <pre className="logs" style={{ maxHeight: 160 }}>{(sources.log || []).slice(-12).join('\n')}</pre>}</Card>
    <Card title="POC 文件仓库（nuclei 模板；漏洞扫描仅执行 nuclei 源规则）"><div className="toolbar">
      <span className="muted">poc://{poc.path || ''}</span>
      {poc.path && <><button onClick={() => refreshPoc(poc.path.split('/').slice(0, -1).join('/'))}>⬆</button><button onClick={() => refreshPoc('')}>根目录</button></>}
      <button onClick={async () => { const name = await askText('新建文件夹', '名'); if (name) api.pocMkdir((poc.path ? poc.path + '/' : '') + name).then(() => refreshPoc(poc.path)).catch(() => undefined); }}>＋ 文件夹</button>
      <label className="inline" style={{ cursor: 'pointer', border: '1px solid var(--border)', borderRadius: 6, padding: '5px 12px' }}>⬆ 文件<input type="file" accept=".yml,.yaml" multiple style={{ display: 'none' }} onChange={async (e) => { await uploadPocFiles(Array.from(e.target.files || [])); e.target.value = ''; }} /></label>
      <label className="inline" style={{ cursor: 'pointer', border: '1px solid var(--border)', borderRadius: 6, padding: '5px 12px' }}>📁 文件夹<input ref={dirInputRef} type="file" multiple style={{ display: 'none' }} onChange={async (e) => { await uploadPocFiles(Array.from(e.target.files || [])); e.target.value = ''; }} /></label>
      <button onClick={() => api.pocImport(poc.path || '').then((r: any) => { setPocMsg({ ok: true, text: `导入 ${r.imported} 条` }); refresh(); }).catch((ex: any) => setPocMsg({ ok: false, text: ex.message }))}>导入目录</button></div>
      {pocMsg && <div className={pocMsg.ok ? 'ok' : 'err'} style={{ marginTop: 6 }}>{pocMsg.text}</div>}
      <Table cols={['name', 'is_dir', 'size', 'mod_time']} rows={poc.entries || []}
        actions={(x: any) => (<span>{x.is_dir && <button onClick={() => refreshPoc((poc.path ? poc.path + '/' : '') + x.name)}>进入</button>}
          <button onClick={async () => { if (await askConfirm('删除 ' + x.name + '？')) api.pocDelete((poc.path ? poc.path + '/' : '') + x.name).then(() => refreshPoc(poc.path)).catch(() => undefined); }}>删除</button></span>)} /></Card>
    <Card title="POC 目录监控"><div className="toolbar">
      <label className="inline"><input type="checkbox" checked={!!watcher?.enabled} onChange={(e) => api.setWatcher({ enabled: e.target.checked, interval_sec: watcher?.interval_sec || 60 }).then(setWatcher)} />启用</label>
      <label>间隔(秒)<input type="number" style={{ width: 80 }} value={watcher?.interval_sec ?? 60} onBlur={(e: any) => api.setWatcher({ enabled: watcher?.enabled ?? true, interval_sec: +e.target.value }).then(setWatcher)} /></label>
      {watcher && <span className="muted">文件 {watcher.watching_files} · 上次 {((watcher.last_check || '') + '').slice(11, 19)}</span>}</div></Card>
    <div className="toolbar">
      <select value={filters.source} onChange={(e) => setF({ source: e.target.value })}><option value="">全部来源</option><option value="nuclei">nuclei</option></select>
      <select value={filters.severity} onChange={(e) => setF({ severity: e.target.value })}><option value="">全部等级</option>{['critical', 'high', 'medium', 'low', 'info'].map((x) => <option key={x} value={x}>{x}</option>)}</select>
      <span className="muted">批量启停：</span>
      {[['critical', '严重'], ['high', '高危'], ['medium', '中危'], ['low', '低危'], ['info', '信息']].map(([v, l]) => (
        <label key={v} className="inline" style={{ cursor: 'pointer' }}>
          <input type="checkbox" checked={bulkSev.includes(v)} onChange={(e) => setBulkSev(e.target.checked ? [...bulkSev, v] : bulkSev.filter((x) => x !== v))} />{l}
        </label>
      ))}
      <button disabled={!bulkSev.length} onClick={() => bulkToggle(true)}>批量启用</button>
      <button disabled={!bulkSev.length} onClick={() => bulkToggle(false)}>批量停用</button>
      {bulkMsg && <span className="muted">{bulkMsg}</span>}
      <select value={filters.enabled} onChange={(e) => setF({ enabled: e.target.value })}><option value="">启用状态</option><option value="true">已启用</option><option value="false">已停用</option></select>
      <select value={filters.supported} onChange={(e) => setF({ supported: e.target.value })}><option value="">可执行性</option><option value="true">可执行</option><option value="false">不可执行</option></select>
      <input className="search" placeholder="搜索" value={filters.q} onChange={(e) => setF({ q: e.target.value })} /><span className="muted">共 {data.total} 条</span>
      <input className="search" placeholder="测试目标" value={testTarget} onChange={(e) => setTestTarget(e.target.value)} style={{ marginLeft: 'auto' }} />
      {testRes && (testRes.loading ? <span className="muted">测试中…</span> : <span className={testRes.matched ? 'ok' : 'err'}>{testRes.matched ? '命中' : testRes.error ? testRes.error.slice(0, 50) : '未命中'}</span>)}</div>
    <Card><Table cols={['id', 'source', 'rule_id', 'name', 'severity', 'tags', 'supported', 'enabled']} rows={data.items || []}
      actions={(r: any) => (<span><button onClick={() => toggle(r.id, !r.enabled)}>{r.enabled ? '停用' : '启用'}</button>
        <button onClick={() => runTest(r.id)}>测试</button><button onClick={() => showDetail(r.id)}>YAML</button><button onClick={() => del(r.id)}>删除</button></span>)} />
      <Pager total={data.total || 0} page={pg} setPage={setPg} size={pSize} setSize={setPSize} /></Card>
    {detail && (<div className="modal" onClick={() => setDetail(null)}><div className="modal-body" onClick={(e) => e.stopPropagation()}>
      <div className="modal-head"><h3>{detail.rule_id}</h3><button onClick={() => setDetail(null)}>关闭</button></div><pre className="logs">{detail.raw}</pre></div></div>)}</div>); }

const NAV = [['#', '仪表盘'], ['#assets', '资产管理'], ['#vulns', '漏洞风险'], ['#weakness', '弱点管理'], ['#tasks', '扫描任务'], ['#monitor', '资产监控'], ['#leaks', '代码/文档泄露'], ['#pan', '网盘检测'], ['#reports', '报告管理'], ['#logs', '日志管理'], ['#settings', '系统设置']];
// 不依赖项目的全局页面：无项目时也可正常使用
const GLOBAL_PAGES = ['#rules', '#settings'];

export default function App() { const [logged, setLogged] = useState(!!getToken()); const [projects, setProjects] = useState<Project[]>([]);
  // 主题：灰色已下线，历史本地存储的 gray 回落深色
  const [theme, setTheme] = useState(localStorage.getItem('theme') === 'light' ? 'light' : 'dark');
  const applyTheme = (t: string) => { setTheme(t); localStorage.setItem('theme', t); document.documentElement.dataset.theme = t; };
  const [pid, setPid] = useState<number>(0); const [hash, setHash] = useState(window.location.hash || '#');
  // 角色态：登录响应写入 localStorage；刷新会话后经 /auth/me 恢复（401 由 request 统一踢回登录页）
  const [me, setMe] = useState<{ username: string; role: string }>(() => ({ username: '', role: getRole() }));
  const [userOpen, setUserOpen] = useState(false); // 头像点击弹出用户信息
  useEffect(() => { const fn = () => setHash(window.location.hash || '#'); window.addEventListener('hashchange', fn); return () => window.removeEventListener('hashchange', fn); }, []);
  useEffect(() => { if (logged) api.me().then((r: any) => { setMe(r); setRole(r.role || 'viewer'); }).catch(() => undefined); }, [logged]);
  useEffect(() => { if (logged) api.projects().then((ps: Project[]) => { setProjects(ps); const saved = +(localStorage.getItem('pid') || 0); if (ps.length && (!saved || !ps.find((p) => p.id === saved))) setPid(ps[0].id); else if (saved) setPid(saved); }).catch(() => undefined); }, [logged]);
  useEffect(() => { if (pid) localStorage.setItem('pid', String(pid)); }, [pid]);
    const addProject = async () => {
    const name = await askText('新建项目', '项目名称');
    if (!name) return;
    await api.createProject(name, '');
    const ps = await api.projects();
    setProjects(ps);
    setPid(ps[ps.length - 1].id);
  };
  const delProject = async () => {
    const cur = (projects.find((x: any) => x.id === pid) || {}).name;
    if (!(await askConfirm('确认删除项目 ' + cur + ' ？'))) return;
    await api.deleteProject(pid);
    localStorage.removeItem('pid');
    const ps = await api.projects();
    setProjects(ps);
    setPid(ps.length ? ps[0].id : 0);
  };

if (!logged) return <Login onOk={() => setLogged(true)} />;
  const page = hash.split('?')[0];
  const ROLE_LABEL: Record<string, string> = { admin: '管理员', operator: '操作员', auditor: '审计员', viewer: '只读' };
  // 菜单按角色过滤：操作员/审计员（及只读 viewer）不可见系统设置
  const nav = NAV.filter(([h]) => h !== '#settings' || isAdmin());
  // 侧边栏折叠：localStorage 记忆（收起后仅显示首字图标条，hover 有全名提示）
  const sideCollapsed = localStorage.getItem('cysec.sidebar') === '1';
  const toggleSidebar = () => {
    localStorage.setItem('cysec.sidebar', sideCollapsed ? '0' : '1');
    setHash(window.location.hash || '#'); // 触发重渲染（借用既有 state）
  };
  return (<div className="app">
      <header>
        <button className="side-toggle" title={sideCollapsed ? '展开菜单' : '收起菜单'} onClick={toggleSidebar}>☰</button>
        <div className="brand">Cysec-Scan <span className="muted">攻击面资产发现与风险检测平台</span></div>
        <div className="proj-select">
          项目：
          <select value={pid} onChange={(e) => setPid(+e.target.value)}>
            {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
          {canWrite() && <button onClick={addProject}>+ 项目</button>}
          {canWrite() && pid > 0 && <button onClick={delProject}>删除项目</button>}
        </div>
        <div className="theme-switch">
          {([['dark', '深色'], ['light', '浅色']] as [string, string][]).map(([v, l]) => (
            <button key={v} className={theme === v ? 'active' : ''} onClick={() => applyTheme(v)}>{l}</button>
          ))}
        </div>
        <div className="top-right">
          <a className="logout-link" href="#login" onClick={() => { localStorage.removeItem('token'); setRole(''); setLogged(false); }}>退出</a>
          {me.username && (<span className="user-wrap">
            <button type="button" className="user-avatar" title={me.username}
              onClick={() => setUserOpen(!userOpen)}>
              {(me.username[0] || 'U').toUpperCase()}
            </button>
            {userOpen && (<>
              <div className="pop-mask" onClick={() => setUserOpen(false)} />
              <div className="user-pop">
                <div><b>{me.username}</b></div>
                <div className="muted">{ROLE_LABEL[me.role] || me.role}</div>
              </div>
            </>)}
          </span>)}
        </div>
      </header>
    <div className={'layout-body' + (sideCollapsed ? ' side-collapsed' : '')}>
      <aside className="sidebar">
        <nav>
          {nav.map(([h, label]) => (
            <a key={h} href={h} className={page === h ? 'active' : ''} title={label}><span className="nav-ico">{label[0]}</span><span className="nav-txt">{label}</span></a>
          ))}
        </nav>
      </aside>
    <main>{pid === 0 && !GLOBAL_PAGES.includes(page) && <Card>请先创建项目</Card>}
      {page === '#settings' && !isAdmin() && <Card>无权限：系统设置仅管理员可见</Card>}
      {pid > 0 && page === '#' && <Dashboard pid={pid} />}{pid > 0 && page === '#assets' && <Assets pid={pid} />}
      {pid > 0 && page === '#vulns' && <Vulns pid={pid} />}{pid > 0 && page === '#weakness' && <WeaknessPanel pid={pid} />}{pid > 0 && page === '#tasks' && <Tasks pid={pid} />}
      {pid > 0 && page === '#monitor' && <Monitor pid={pid} />}{pid > 0 && page === '#leaks' && <LeakPanel pid={pid} />}{pid > 0 && page === '#pan' && <LeakPanel pid={pid} initTab="pan" />}{pid > 0 && page === '#reports' && <ReportsPanel pid={pid} />}{pid > 0 && page === '#import' && <ImportPanel pid={pid} />}
      {pid > 0 && page === '#changes' && <Changes pid={pid} />}{page === '#logs' && <LogsPanel pid={pid} />}{isAdmin() && page === '#rules' && <VulnRules />}
      {isAdmin() && page === '#settings' && <Settings pid={pid} />}</main>
    </div>
    <footer className="muted">仅用于已授权资产的安全检测</footer><AskDialog /></div>); }
