import React, { useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  ArrowUpDown,
  ChevronRight,
  Cloud,
  Copy,
  Cpu,
  Download,
  Edit3,
  FileText,
  Film,
  Filter,
  Folder,
  FolderPlus,
  HardDrive,
  Home,
  Image as ImageIcon,
  LayoutGrid,
  List,
  Monitor,
  Music,
  Network,
  Package,
  PanelRight,
  Pin,
  Plus,
  RefreshCw,
  Scissors,
  Search,
  Settings,
  Share2,
  Tag,
  Trash2,
  ClipboardPaste,
  RotateCcw,
  X,
} from 'lucide-react';
import { OsSystemState, VfsNode } from '../os/types';
import { vfsMkdir, vfsRemove, vfsWriteFile } from '../os/engine';

const MAX_TABS = 6;
const MAX_DIR_ENTRIES = 128;
const TRASH_RETENTION_DAYS = 30;

interface FileManagerAppProps {
  osState: OsSystemState;
  setOsState: React.Dispatch<React.SetStateAction<OsSystemState>>;
  initialPath?: string;
  onLaunchAppByName: (name: string) => void;
}

interface FmTab {
  id: number;
  cwd: string;
  history: string[];
  historyPos: number;
}

interface ClipboardState {
  op: 'cut' | 'copy';
  uri: string;
  kind: 'dir' | 'file';
  name: string;
  content: string;
}

type SortField = 'name' | 'size' | 'kind';

function getTabLabel(uri: string): string {
  if (uri === 'abanto://' || uri === 'abanto:///') return 'Home';
  if (uri === 'usb0://') return 'usb0://';
  if (uri === 'abanto://trash') return 'Recycle Bin';
  if (uri.startsWith('net://')) return uri === 'net://cloud' ? 'Cloud' : 'Network';
  const parts = uri.replace(/\/+$/, '').split('/');
  const last = parts[parts.length - 1] || 'Home';
  return last.charAt(0).toUpperCase() + last.slice(1);
}

function getParentUri(uri: string): string {
  if (uri === 'abanto://' || uri === 'usb0://' || uri.startsWith('net://')) return 'abanto://';
  const scheme = uri.startsWith('usb0://') ? 'usb0://' : 'abanto://';
  const rest = uri.slice(scheme.length).replace(/\/+$/, '');
  const idx = rest.lastIndexOf('/');
  if (idx === -1) return scheme;
  return scheme + rest.slice(0, idx);
}

function getBreadcrumbs(uri: string): Array<{ label: string; uri: string }> {
  if (uri.startsWith('net://')) {
    return [
      { label: 'abanto://', uri: 'abanto://' },
      { label: uri === 'net://cloud' ? 'Cloud / NetDrive' : 'Network', uri },
    ];
  }
  const scheme = uri.startsWith('usb0://') ? 'usb0://' : 'abanto://';
  const rest = uri.slice(scheme.length).replace(/\/+$/, '');
  const crumbs: Array<{ label: string; uri: string }> = [
    { label: scheme === 'usb0://' ? 'usb0://' : 'abanto://', uri: scheme },
  ];
  if (!rest) return crumbs;
  let acc = scheme;
  for (const seg of rest.split('/')) {
    if (!seg) continue;
    acc = acc === scheme ? `${scheme}${seg}` : `${acc}/${seg}`;
    crumbs.push({ label: seg, uri: acc });
  }
  return crumbs;
}

function renderFileIcon(node: VfsNode, sizeClass = 'h-7 w-7') {
  if (node.kind === 'dir') {
    return <Folder className={`${sizeClass} fill-amber-400 text-amber-300 drop-shadow`} />;
  }
  const lower = node.name.toLowerCase();
  if (lower.endsWith('.aep')) return <Package className={`${sizeClass} text-sky-400`} />;
  if (lower.endsWith('.adm')) return <Cpu className={`${sizeClass} text-orange-400`} />;
  if (lower.endsWith('.mp3') || lower.endsWith('.wav') || lower.endsWith('.flac')) {
    return <Music className={`${sizeClass} text-pink-400`} />;
  }
  if (lower.endsWith('.mp4') || lower.endsWith('.mkv') || lower.endsWith('.asbc')) {
    return <Film className={`${sizeClass} text-purple-400`} />;
  }
  if (lower.endsWith('.png') || lower.endsWith('.jpg') || lower.endsWith('.webp')) {
    return <ImageIcon className={`${sizeClass} text-emerald-400`} />;
  }
  return <FileText className={`${sizeClass} text-sky-200`} />;
}

export const FileManagerApp: React.FC<FileManagerAppProps> = ({
  osState,
  setOsState,
  initialPath,
  onLaunchAppByName,
}) => {
  const startUri = initialPath || 'abanto://documents';
  const [tabSeq, setTabSeq] = useState(3);
  const [tabs, setTabs] = useState<FmTab[]>([
    { id: 1, cwd: startUri, history: [startUri], historyPos: 0 },
    { id: 2, cwd: 'abanto://', history: ['abanto://'], historyPos: 0 },
  ]);
  const [activeTabId, setActiveTabId] = useState(1);
  const [selectedUri, setSelectedUri] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterMode, setFilterMode] = useState<'all' | 'dir' | 'aep' | 'adm'>('all');
  const [sortField, setSortField] = useState<SortField>('name');
  const [sortAsc, setSortAsc] = useState(true);
  const [viewMode, setViewMode] = useState<'grid' | 'details'>('grid');
  const [previewOpen, setPreviewOpen] = useState(true);
  const [clipboard, setClipboard] = useState<ClipboardState | null>(null);
  const [newMenuOpen, setNewMenuOpen] = useState(false);
  const [renameTarget, setRenameTarget] = useState<VfsNode | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [statusMsg, setStatusMsg] = useState('Ready · abantofs.adm v24 · 30-day Trash');
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; node: VfsNode } | null>(null);
  const [showSettingsModal, setShowSettingsModal] = useState(false);

  const activeTab = tabs.find((t) => t.id === activeTabId) || tabs[0];
  const cwd = activeTab.cwd;

  const navigate = (uri: string) => {
    setSelectedUri(null);
    setCtxMenu(null);
    setTabs((prev) =>
      prev.map((t) => {
        if (t.id !== activeTab.id) return t;
        const sliced = t.history.slice(0, t.historyPos + 1);
        sliced.push(uri);
        return { ...t, cwd: uri, history: sliced, historyPos: sliced.length - 1 };
      }),
    );
  };

  const goBack = () => {
    setTabs((prev) =>
      prev.map((t) => {
        if (t.id !== activeTab.id || t.historyPos <= 0) return t;
        const pos = t.historyPos - 1;
        return { ...t, cwd: t.history[pos], historyPos: pos };
      }),
    );
  };

  const goForward = () => {
    setTabs((prev) =>
      prev.map((t) => {
        if (t.id !== activeTab.id || t.historyPos >= t.history.length - 1) return t;
        const pos = t.historyPos + 1;
        return { ...t, cwd: t.history[pos], historyPos: pos };
      }),
    );
  };

  const addTab = () => {
    if (tabs.length >= MAX_TABS) {
      setStatusMsg(`Maximum ${MAX_TABS} tabs reached (zero-heap static array)`);
      return;
    }
    const id = tabSeq;
    setTabSeq((n) => n + 1);
    setTabs((prev) => [...prev, { id, cwd: 'abanto://', history: ['abanto://'], historyPos: 0 }]);
    setActiveTabId(id);
  };

  const closeTab = (id: number) => {
    if (tabs.length <= 1) return;
    const next = tabs.filter((t) => t.id !== id);
    setTabs(next);
    if (activeTabId === id) {
      setActiveTabId(next[0].id);
    }
  };

  const entries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list: VfsNode[] = [];
    for (const node of Object.values(osState.vfs)) {
      if (node.parentUri !== cwd || node.uri === cwd) continue;
      if (filterMode === 'dir' && node.kind !== 'dir') continue;
      if (filterMode === 'aep' && !node.name.toLowerCase().endsWith('.aep')) continue;
      if (filterMode === 'adm' && !node.name.toLowerCase().endsWith('.adm')) continue;
      if (q && !node.name.toLowerCase().includes(q)) continue;
      list.push(node);
      if (list.length >= MAX_DIR_ENTRIES) break;
    }
    list.sort((a, b) => {
      if (a.kind !== b.kind) return a.kind === 'dir' ? -1 : 1;
      let cmp = 0;
      if (sortField === 'name') cmp = a.name.localeCompare(b.name);
      else if (sortField === 'size') cmp = a.sizeBytes - b.sizeBytes;
      else cmp = a.kind.localeCompare(b.kind);
      return sortAsc ? cmp : -cmp;
    });
    return list;
  }, [osState.vfs, cwd, searchQuery, filterMode, sortField, sortAsc]);

  const selectedNode = entries.find((e) => e.uri === selectedUri) || null;

  const createNewFolder = () => {
    setNewMenuOpen(false);
    const targetBase = cwd.startsWith('net://') ? 'abanto://documents' : cwd;
    let idx = 1;
    let candidate = `${targetBase === 'abanto://' ? 'abanto://' : `${targetBase}/`}NewFolder`;
    while (osState.vfs[candidate]) {
      idx++;
      candidate = `${targetBase === 'abanto://' ? 'abanto://' : `${targetBase}/`}NewFolder${idx}`;
    }
    const res = vfsMkdir(osState, candidate);
    if (res.ok) {
      setOsState(res.state);
      setStatusMsg(`Created folder ${candidate}`);
    } else {
      setStatusMsg(res.error);
    }
  };

  const createNewFile = () => {
    setNewMenuOpen(false);
    const targetBase = cwd.startsWith('net://') ? 'abanto://documents' : cwd;
    let idx = 1;
    let candidate = `${targetBase === 'abanto://' ? 'abanto://' : `${targetBase}/`}note_${idx}.txt`;
    while (osState.vfs[candidate]) {
      idx++;
      candidate = `${targetBase === 'abanto://' ? 'abanto://' : `${targetBase}/`}note_${idx}.txt`;
    }
    const res = vfsWriteFile(osState, candidate, 'Abanto AFS v24 Document\n');
    if (res.ok) {
      setOsState(res.state);
      setStatusMsg(`Created file ${candidate}`);
    } else {
      setStatusMsg(res.error);
    }
  };

  const moveNodeToTrash = (node: VfsNode) => {
    if (cwd === 'abanto://trash') {
      const rm = vfsRemove(osState, node.uri);
      if (rm.ok) {
        setOsState(rm.state);
        setSelectedUri(null);
        setStatusMsg(`Permanently deleted ${node.name}`);
      }
      return;
    }
    const trashUri = `abanto://trash/${node.name}`;
    const payload = `[TRASH_META origin=${node.uri} kind=${node.kind} expire_days=${TRASH_RETENTION_DAYS}]\n${node.content}`;
    const wr = vfsWriteFile(osState, trashUri, payload);
    if (!wr.ok) {
      setStatusMsg(wr.error);
      return;
    }
    const rm = vfsRemove(wr.state, node.uri);
    if (rm.ok) {
      setOsState(rm.state);
      setSelectedUri(null);
      setStatusMsg(`Moved ${node.name} to Recycle Bin (auto-expires in ${TRASH_RETENTION_DAYS} days)`);
    }
  };

  const restoreFromTrash = (node: VfsNode) => {
    const match = node.content.match(/origin=([^\s\]]+)/);
    const origUri = match ? match[1] : `abanto://documents/${node.name}`;
    const body = node.content.replace(/^\[TRASH_META[^\]]*\]\n?/, '');
    const wr = vfsWriteFile(osState, origUri, body);
    if (!wr.ok) {
      setStatusMsg(wr.error);
      return;
    }
    const rm = vfsRemove(wr.state, node.uri);
    if (rm.ok) {
      setOsState(rm.state);
      setSelectedUri(null);
      setStatusMsg(`Restored ${node.name} to ${origUri}`);
    }
  };

  const handlePaste = () => {
    if (!clipboard || cwd.startsWith('net://')) return;
    const destUri = cwd === 'abanto://' || cwd === 'usb0://' ? `${cwd}${clipboard.name}` : `${cwd}/${clipboard.name}`;
    const wr =
      clipboard.kind === 'dir'
        ? vfsMkdir(osState, destUri)
        : vfsWriteFile(osState, destUri, clipboard.content);
    if (!wr.ok) {
      setStatusMsg(wr.error);
      return;
    }
    let nextState = wr.state;
    if (clipboard.op === 'cut' && clipboard.uri !== destUri) {
      const rm = vfsRemove(nextState, clipboard.uri);
      if (rm.ok) nextState = rm.state;
      setClipboard(null);
    }
    setOsState(nextState);
    setStatusMsg(`${clipboard.op === 'cut' ? 'Moved' : 'Copied'} ${clipboard.name} -> ${destUri}`);
  };

  const applyRename = () => {
    if (!renameTarget) return;
    const clean = renameValue.trim().replace(/[\\/]/g, '');
    if (!clean) {
      setRenameTarget(null);
      return;
    }
    const parent = getParentUri(renameTarget.uri);
    const destUri = parent === 'abanto://' || parent === 'usb0://' ? `${parent}${clean}` : `${parent}/${clean}`;
    const wr =
      renameTarget.kind === 'dir'
        ? vfsMkdir(osState, destUri)
        : vfsWriteFile(osState, destUri, renameTarget.content);
    if (!wr.ok) {
      setStatusMsg(wr.error);
      return;
    }
    const rm = vfsRemove(wr.state, renameTarget.uri);
    if (rm.ok) {
      setOsState(rm.state);
      setSelectedUri(destUri);
      setStatusMsg(`Renamed ${renameTarget.name} -> ${clean}`);
    }
    setRenameTarget(null);
  };

  const sendToDesktop = (node: VfsNode) => {
    if (!node.name.toLowerCase().endsWith('.aep')) return;
    const stem = node.name.replace(/\.aep$/i, '');
    const ashUri = `abanto://desktop/${stem}.ash`;
    const payload = `name=${stem}\nicon=app\ntarget=/apps/${stem}.aep\n`;
    const wr = vfsWriteFile(osState, ashUri, payload);
    if (wr.ok) {
      setOsState(wr.state);
      setStatusMsg(`Created desktop shortcut ${ashUri}`);
    }
  };

  const openNode = (node: VfsNode) => {
    if (cwd === 'abanto://trash') {
      restoreFromTrash(node);
      return;
    }
    if (node.kind === 'dir') {
      navigate(node.uri);
      return;
    }
    const lower = node.name.toLowerCase();
    if (lower.endsWith('.aep')) {
      const stem = lower.replace(/\.aep$/, '');
      onLaunchAppByName(stem);
      setStatusMsg(`Launched ${node.name} via sys_package_run`);
    } else if (lower.endsWith('.mp4') || lower.endsWith('.asbc') || lower.endsWith('.mp3') || lower.endsWith('.wav')) {
      onLaunchAppByName('videoplayer');
      setStatusMsg(`Opened ${node.name} in videoplayer.aep`);
    } else {
      setPreviewOpen(true);
      setSelectedUri(node.uri);
    }
  };

  const pinnedItems = [
    { label: 'Home', uri: 'abanto://', icon: <Home className="h-3.5 w-3.5 text-sky-300" /> },
    { label: 'Desktop', uri: 'abanto://desktop', icon: <Monitor className="h-3.5 w-3.5 text-cyan-300" /> },
    { label: 'Downloads', uri: 'abanto://downloads', icon: <Download className="h-3.5 w-3.5 text-emerald-300" /> },
    { label: 'Documents', uri: 'abanto://documents', icon: <FileText className="h-3.5 w-3.5 text-blue-300" /> },
    { label: 'Music', uri: 'abanto://music', icon: <Music className="h-3.5 w-3.5 text-pink-300" /> },
    { label: 'Recycle Bin', uri: 'abanto://trash', icon: <Trash2 className="h-3.5 w-3.5 text-rose-300" /> },
  ];

  const driveItems = [
    { label: 'abanto:// (System)', uri: 'abanto://' },
    { label: 'C://', uri: 'abanto://apps' },
    { label: 'D://', uri: 'abanto://documents' },
    { label: 'E://', uri: 'abanto://samples' },
    { label: 'F://', uri: 'usb0://' },
  ];

  return (
    <div
      className="relative flex h-full w-full flex-col bg-[#081529] text-slate-100 select-none"
      onClick={() => {
        setCtxMenu(null);
        setNewMenuOpen(false);
      }}
    >
      {/* [ক] Top Tab Bar (MAX_TABS = 6) */}
      <div className="flex h-9 items-center gap-1 border-b border-sky-400/20 bg-[#0d203d] px-2">
        {tabs.map((tab) => {
          const isAct = tab.id === activeTab.id;
          return (
            <div
              key={tab.id}
              onClick={() => {
                setActiveTabId(tab.id);
                setSelectedUri(null);
              }}
              className={`group flex h-7 max-w-[150px] min-w-[96px] cursor-pointer items-center justify-between gap-2 rounded-t-md border px-2.5 text-xs transition-colors ${
                isAct
                  ? 'border-sky-400/50 border-b-transparent bg-[#0a1b33] font-semibold text-white'
                  : 'border-white/10 bg-[#13294b]/70 text-slate-300 hover:bg-[#193560]'
              }`}
            >
              <span className="truncate">{getTabLabel(tab.cwd)}</span>
              {tabs.length > 1 && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    closeTab(tab.id);
                  }}
                  className="rounded p-0.5 text-slate-400 hover:bg-white/15 hover:text-white"
                  title="Close tab"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>
          );
        })}
        <button
          type="button"
          onClick={addTab}
          disabled={tabs.length >= MAX_TABS}
          className="ml-1 flex h-6 w-6 items-center justify-center rounded border border-white/10 bg-white/5 text-slate-200 hover:bg-sky-500/25 disabled:opacity-40"
          title={`New tab (max ${MAX_TABS})`}
        >
          <Plus className="h-3.5 w-3.5" />
        </button>
        <span className="ml-auto font-mono text-[10px] text-sky-300/70">
          filemanager.aep [AEP8] · {tabs.length}/{MAX_TABS} tabs
        </span>
      </div>

      {/* [খ] Navigation, Breadcrumb & Inline Search Bar */}
      <div className="flex h-10 items-center gap-1.5 border-b border-white/10 bg-[#0a1b33] px-2">
        <button
          type="button"
          onClick={goBack}
          disabled={activeTab.historyPos <= 0}
          className="flex h-7 w-7 items-center justify-center rounded hover:bg-white/10 disabled:opacity-35"
          title="Back"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          onClick={goForward}
          disabled={activeTab.historyPos >= activeTab.history.length - 1}
          className="flex h-7 w-7 items-center justify-center rounded hover:bg-white/10 disabled:opacity-35"
          title="Forward"
        >
          <ArrowRight className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          onClick={() => navigate(getParentUri(cwd))}
          className="flex h-7 w-7 items-center justify-center rounded hover:bg-white/10"
          title="Up one level"
        >
          <ArrowUp className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          onClick={() => setStatusMsg(`Refreshed ${cwd} (${entries.length} items)`)}
          className="flex h-7 w-7 items-center justify-center rounded hover:bg-white/10"
          title="Refresh"
        >
          <RefreshCw className="h-3.5 w-3.5" />
        </button>

        {/* Breadcrumb */}
        <div className="flex h-7 flex-1 items-center gap-1 overflow-hidden rounded border border-sky-400/25 bg-[#06101f] px-2 text-xs">
          <Home className="h-3.5 w-3.5 shrink-0 text-sky-400" />
          {getBreadcrumbs(cwd).map((crumb, idx) => (
            <React.Fragment key={crumb.uri}>
              {idx > 0 && <ChevronRight className="h-3 w-3 shrink-0 text-slate-500" />}
              <button
                type="button"
                onClick={() => navigate(crumb.uri)}
                className="truncate rounded px-1 py-0.5 text-sky-100 hover:bg-sky-500/20"
              >
                {crumb.label}
              </button>
            </React.Fragment>
          ))}
        </div>

        {/* Inline Search */}
        <div className="relative flex h-7 w-48 items-center rounded border border-white/15 bg-[#06101f] px-2">
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search..."
            className="w-full bg-transparent text-xs text-slate-100 placeholder-slate-500 outline-none"
          />
          <Search className="h-3.5 w-3.5 shrink-0 text-slate-400" />
        </div>

        <button
          type="button"
          onClick={() => setPreviewOpen((v) => !v)}
          className={`flex h-7 w-7 items-center justify-center rounded border ${
            previewOpen ? 'border-sky-400/50 bg-sky-500/20 text-sky-200' : 'border-transparent hover:bg-white/10 text-slate-400'
          }`}
          title="Toggle Preview Pane"
        >
          <PanelRight className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* [গ] Action Command Ribbon */}
      <div className="relative flex h-10 items-center justify-between gap-2 border-b border-white/10 bg-[#0e2240] px-2 text-xs">
        <div className="flex items-center gap-1">
          <div className="relative">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                setNewMenuOpen((o) => !o);
              }}
              className="flex h-7 items-center gap-1 rounded border border-sky-400/40 bg-sky-600/30 px-2.5 font-semibold text-sky-100 hover:bg-sky-500/40"
            >
              <Plus className="h-3.5 w-3.5" /> New
            </button>
            {newMenuOpen && (
              <div
                onClick={(e) => e.stopPropagation()}
                className="absolute left-0 top-8 z-30 w-40 rounded-md border border-sky-400/40 bg-[#0b1f3d] p-1 shadow-xl"
              >
                <button
                  type="button"
                  onClick={createNewFolder}
                  className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left hover:bg-sky-500/25"
                >
                  <FolderPlus className="h-3.5 w-3.5 text-amber-300" /> New Folder
                </button>
                <button
                  type="button"
                  onClick={createNewFile}
                  className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left hover:bg-sky-500/25"
                >
                  <FileText className="h-3.5 w-3.5 text-sky-300" /> New Text File
                </button>
              </div>
            )}
          </div>
          <button
            type="button"
            disabled={!selectedNode}
            onClick={() => {
              if (!selectedNode) return;
              setClipboard({
                op: 'cut',
                uri: selectedNode.uri,
                kind: selectedNode.kind,
                name: selectedNode.name,
                content: selectedNode.content,
              });
              setStatusMsg(`Cut ${selectedNode.name}`);
            }}
            className="flex h-7 items-center gap-1 rounded px-2 hover:bg-white/10 disabled:opacity-35"
            title="Cut"
          >
            <Scissors className="h-3.5 w-3.5" /> Cut
          </button>
          <button
            type="button"
            disabled={!selectedNode}
            onClick={() => {
              if (!selectedNode) return;
              setClipboard({
                op: 'copy',
                uri: selectedNode.uri,
                kind: selectedNode.kind,
                name: selectedNode.name,
                content: selectedNode.content,
              });
              setStatusMsg(`Copied ${selectedNode.name}`);
            }}
            className="flex h-7 items-center gap-1 rounded px-2 hover:bg-white/10 disabled:opacity-35"
            title="Copy"
          >
            <Copy className="h-3.5 w-3.5" /> Copy
          </button>
          <button
            type="button"
            disabled={!clipboard}
            onClick={handlePaste}
            className="flex h-7 items-center gap-1 rounded px-2 hover:bg-white/10 disabled:opacity-35"
            title="Paste"
          >
            <ClipboardPaste className="h-3.5 w-3.5" /> Paste
          </button>
          <button
            type="button"
            disabled={!selectedNode}
            onClick={() => {
              if (!selectedNode) return;
              setRenameTarget(selectedNode);
              setRenameValue(selectedNode.name);
            }}
            className="flex h-7 items-center gap-1 rounded px-2 hover:bg-white/10 disabled:opacity-35"
            title="Rename"
          >
            <Edit3 className="h-3.5 w-3.5" /> Rename
          </button>
          <button
            type="button"
            disabled={!selectedNode}
            onClick={() => selectedNode && setStatusMsg(`Mesh share URI ready: ${selectedNode.uri}`)}
            className="flex h-7 items-center gap-1 rounded px-2 hover:bg-white/10 disabled:opacity-35"
            title="Share"
          >
            <Share2 className="h-3.5 w-3.5" /> Share
          </button>
          <button
            type="button"
            disabled={!selectedNode}
            onClick={() => selectedNode && moveNodeToTrash(selectedNode)}
            className="flex h-7 items-center gap-1 rounded px-2 text-rose-300 hover:bg-rose-500/20 disabled:opacity-35"
            title={cwd === 'abanto://trash' ? 'Delete permanently' : 'Move to 30-day Recycle Bin'}
          >
            <Trash2 className="h-3.5 w-3.5" /> Delete
          </button>
          {cwd === 'abanto://trash' && selectedNode && (
            <button
              type="button"
              onClick={() => restoreFromTrash(selectedNode)}
              className="flex h-7 items-center gap-1 rounded border border-emerald-400/40 bg-emerald-500/20 px-2 text-emerald-200 hover:bg-emerald-500/30"
            >
              <RotateCcw className="h-3.5 w-3.5" /> Restore
            </button>
          )}
        </div>

        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() =>
              setFilterMode((m) => (m === 'all' ? 'dir' : m === 'dir' ? 'aep' : m === 'aep' ? 'adm' : 'all'))
            }
            className="flex h-7 items-center gap-1 rounded px-2 hover:bg-white/10"
            title="Cycle Filter"
          >
            <Filter className="h-3.5 w-3.5" /> {filterMode.toUpperCase()}
          </button>
          <button
            type="button"
            onClick={() => {
              if (sortField === 'name' && sortAsc) setSortAsc(false);
              else if (sortField === 'name') {
                setSortField('size');
                setSortAsc(false);
              } else {
                setSortField('name');
                setSortAsc(true);
              }
            }}
            className="flex h-7 items-center gap-1 rounded px-2 hover:bg-white/10"
            title="Sort"
          >
            <ArrowUpDown className="h-3.5 w-3.5" /> Sort
          </button>
          <button
            type="button"
            onClick={() => setViewMode((v) => (v === 'grid' ? 'details' : 'grid'))}
            className="flex h-7 items-center gap-1 rounded px-2 hover:bg-white/10"
            title="Toggle Grid/Details"
          >
            {viewMode === 'grid' ? <LayoutGrid className="h-3.5 w-3.5" /> : <List className="h-3.5 w-3.5" />}
            {viewMode === 'grid' ? 'Grid' : 'Details'}
          </button>
        </div>
      </div>

      {/* Main Split Area: [ঘ] Sidebar + [ঙ] File Canvas + Optional Preview */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        {/* [ঘ] Left Navigation Tree (~200px) */}
        <aside className="flex w-[200px] shrink-0 flex-col border-r border-white/10 bg-[#0a182d] text-xs">
          <div className="flex-1 overflow-y-auto p-2 space-y-3">
            {/* Pinned */}
            <div>
              <div className="mb-1 px-2 text-[10px] font-bold uppercase tracking-wider text-sky-400/80">
                Pinned
              </div>
              {pinnedItems.map((item) => {
                const active = cwd === item.uri;
                return (
                  <button
                    key={item.label}
                    type="button"
                    onClick={() => navigate(item.uri)}
                    className={`relative flex w-full items-center gap-2 rounded px-2 py-1.5 text-left transition-colors ${
                      active ? 'bg-sky-500/25 text-white font-semibold' : 'text-slate-300 hover:bg-white/5'
                    }`}
                  >
                    {active && <span className="absolute left-0 top-1 bottom-1 w-0.5 rounded bg-sky-400" />}
                    {item.icon}
                    <span className="flex-1 truncate">{item.label}</span>
                    <Pin className="h-2.5 w-2.5 text-slate-500" />
                  </button>
                );
              })}
            </div>

            {/* Drives */}
            <div>
              <div className="mb-1 px-2 text-[10px] font-bold uppercase tracking-wider text-sky-400/80">
                Drives
              </div>
              {driveItems.map((drv) => (
                <button
                  key={drv.label}
                  type="button"
                  onClick={() => navigate(drv.uri)}
                  className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-slate-300 hover:bg-white/5"
                >
                  <HardDrive className="h-3.5 w-3.5 text-sky-300" />
                  <span className="truncate font-mono text-[11px]">{drv.label}</span>
                </button>
              ))}
            </div>

            {/* Storage & Network */}
            <div>
              <div className="mb-1 px-2 text-[10px] font-bold uppercase tracking-wider text-sky-400/80">
                Storage & Network
              </div>
              <button
                type="button"
                onClick={() => navigate('net://cloud')}
                className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-slate-300 hover:bg-white/5"
              >
                <Cloud className="h-3.5 w-3.5 text-cyan-300" /> Cloud / NetDrive
              </button>
              <button
                type="button"
                onClick={() => navigate('net://lan')}
                className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-slate-300 hover:bg-white/5"
              >
                <Network className="h-3.5 w-3.5 text-emerald-300" /> Network
              </button>
              <button
                type="button"
                onClick={() => {
                  setFilterMode('aep');
                  navigate('abanto://apps');
                }}
                className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-slate-300 hover:bg-white/5"
              >
                <Tag className="h-3.5 w-3.5 text-amber-300" /> Tags
              </button>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowSettingsModal((s) => !s)}
            className="flex items-center gap-2 border-t border-white/10 px-3 py-2 text-left text-slate-300 hover:bg-white/5"
          >
            <Settings className="h-3.5 w-3.5 text-slate-400" /> Settings
          </button>
        </aside>

        {/* [ঙ] Main File Canvas */}
        <main className="flex-1 overflow-y-auto bg-[#071324] p-3">
          {cwd.startsWith('net://') ? (
            <div className="flex h-full flex-col items-center justify-center gap-2 text-center text-slate-400">
              <Network className="h-10 w-10 text-sky-400/60" />
              <div className="text-sm font-semibold text-slate-200">
                {cwd === 'net://cloud' ? 'Cloud / NetDrive (netstack.adm)' : 'Local Mesh Network (0xAB80)'}
              </div>
              <div className="max-w-xs text-xs">
                Connected via zero-heap Ring-3 network hook (`netstack.adm`). Mount remote shares through APM.
              </div>
            </div>
          ) : entries.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center text-xs text-slate-500">
              {cwd === 'abanto://trash'
                ? 'Recycle Bin is empty (30-day auto-expiry active).'
                : 'This folder is empty. Use [+ New] to create a folder or file.'}
            </div>
          ) : viewMode === 'grid' ? (
            <div className="grid grid-cols-[repeat(auto-fill,minmax(108px,1fr))] gap-2.5">
              {entries.map((node) => {
                const isSel = node.uri === selectedUri;
                return (
                  <button
                    key={node.uri}
                    type="button"
                    onClick={() => setSelectedUri(node.uri)}
                    onDoubleClick={() => openNode(node)}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      setSelectedUri(node.uri);
                      setCtxMenu({ x: e.clientX, y: e.clientY, node });
                    }}
                    className={`flex flex-col items-center gap-1.5 rounded-md border p-2.5 text-center transition-colors ${
                      isSel
                        ? 'border-sky-400 bg-sky-500/25 shadow-[0_0_0_1px_rgba(96,165,250,0.5)]'
                        : 'border-transparent hover:border-sky-400/30 hover:bg-white/5'
                    }`}
                  >
                    {renderFileIcon(node, 'h-9 w-9')}
                    <span className="line-clamp-2 w-full break-words text-[11px] leading-tight text-slate-100">
                      {node.name}
                    </span>
                  </button>
                );
              })}
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-white/10 text-[10px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="py-1.5 pl-2">Name</th>
                  <th className="py-1.5">Type</th>
                  <th className="py-1.5 pr-2 text-right">Size</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((node) => {
                  const isSel = node.uri === selectedUri;
                  return (
                    <tr
                      key={node.uri}
                      onClick={() => setSelectedUri(node.uri)}
                      onDoubleClick={() => openNode(node)}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        setSelectedUri(node.uri);
                        setCtxMenu({ x: e.clientX, y: e.clientY, node });
                      }}
                      className={`cursor-pointer border-b border-white/5 ${
                        isSel ? 'bg-sky-500/25 text-white' : 'hover:bg-white/5 text-slate-200'
                      }`}
                    >
                      <td className="flex items-center gap-2 py-1.5 pl-2">
                        {renderFileIcon(node, 'h-4 w-4 shrink-0')}
                        <span className="truncate">{node.name}</span>
                      </td>
                      <td className="py-1.5 font-mono text-[10px] text-slate-400">
                        {node.kind === 'dir' ? 'Folder' : node.name.split('.').pop()?.toUpperCase() || 'FILE'}
                      </td>
                      <td className="py-1.5 pr-2 text-right font-mono text-[10px] text-slate-400">
                        {node.kind === 'dir' ? '—' : `${node.sizeBytes} B`}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </main>

        {/* Preview Pane */}
        {previewOpen && (
          <aside className="flex w-[210px] shrink-0 flex-col border-l border-white/10 bg-[#0a182d] p-3 text-xs">
            <div className="mb-2 text-[10px] font-bold uppercase tracking-wider text-sky-400/80">
              Preview Pane
            </div>
            {selectedNode ? (
              <div className="flex flex-col gap-2 overflow-hidden">
                <div className="flex justify-center rounded border border-white/10 bg-[#06101f] py-4">
                  {renderFileIcon(selectedNode, 'h-12 w-12')}
                </div>
                <div className="truncate font-semibold text-white">{selectedNode.name}</div>
                <div className="font-mono text-[10px] text-slate-400 break-all">{selectedNode.uri}</div>
                <div className="text-[11px] text-slate-300">
                  {selectedNode.kind === 'dir' ? 'AFS v24 Directory' : `${selectedNode.sizeBytes} bytes`}
                </div>
                {selectedNode.kind === 'file' && (
                  <pre className="max-h-40 overflow-auto rounded border border-white/10 bg-[#06101f] p-2 font-mono text-[10px] text-sky-200/90 whitespace-pre-wrap break-all">
                    {selectedNode.content.slice(0, 400)}
                  </pre>
                )}
              </div>
            ) : (
              <div className="text-slate-500">Select an item to preview.</div>
            )}
          </aside>
        )}
      </div>

      {/* Bottom Status Bar */}
      <footer className="flex h-6 items-center justify-between border-t border-white/10 bg-[#0d203d] px-3 text-[11px] text-slate-300">
        <div className="flex items-center gap-3 truncate">
          <span>
            {entries.length} items | {selectedNode ? '1 item selected' : '0 selected'}
          </span>
          <span className="truncate text-sky-300/75">{statusMsg}</span>
        </div>
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setViewMode('grid')}
            className={`rounded p-0.5 ${viewMode === 'grid' ? 'bg-sky-500/30 text-white' : 'text-slate-400'}`}
            title="Grid view"
          >
            <LayoutGrid className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setViewMode('details')}
            className={`rounded p-0.5 ${viewMode === 'details' ? 'bg-sky-500/30 text-white' : 'text-slate-400'}`}
            title="Details view"
          >
            <List className="h-3.5 w-3.5" />
          </button>
        </div>
      </footer>

      {/* Rename Modal */}
      {renameTarget && (
        <div className="absolute inset-0 z-40 flex items-center justify-center bg-black/50">
          <div className="w-72 rounded-lg border border-sky-400/50 bg-[#0d203d] p-4 shadow-2xl">
            <div className="mb-2 text-xs font-semibold text-white">Rename {renameTarget.name}</div>
            <input
              type="text"
              autoFocus
              value={renameValue}
              onChange={(e) => setRenameValue(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') applyRename();
                if (e.key === 'Escape') setRenameTarget(null);
              }}
              className="mb-3 w-full rounded border border-sky-400/40 bg-[#06101f] px-2 py-1 text-xs text-white outline-none"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setRenameTarget(null)}
                className="rounded px-2.5 py-1 text-xs text-slate-300 hover:bg-white/10"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={applyRename}
                className="rounded bg-sky-600 px-3 py-1 text-xs font-semibold text-white hover:bg-sky-500"
              >
                Rename
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Settings Drawer */}
      {showSettingsModal && (
        <div className="absolute bottom-8 left-2 z-40 w-64 rounded-lg border border-sky-400/40 bg-[#0d203d] p-3 text-xs shadow-2xl">
          <div className="mb-2 flex items-center justify-between font-semibold text-white">
            <span>File Manager Settings</span>
            <button type="button" onClick={() => setShowSettingsModal(false)}>
              <X className="h-3.5 w-3.5 text-slate-400" />
            </button>
          </div>
          <div className="space-y-1 text-slate-300">
            <div>Engine: <span className="font-mono text-sky-300">abantofs.adm v24</span></div>
            <div>Sandbox: <span className="font-mono text-emerald-300">AEP8 Zero-Heap</span></div>
            <div>Tab limit: <span className="font-mono">{MAX_TABS}</span></div>
            <div>Recycle Bin expiry: <span className="font-mono">{TRASH_RETENTION_DAYS} days</span></div>
          </div>
        </div>
      )}

      {/* Right-Click Context Menu */}
      {ctxMenu && (
        <div
          style={{ left: Math.min(ctxMenu.x, window.innerWidth - 180), top: Math.min(ctxMenu.y, window.innerHeight - 220) }}
          onClick={(e) => e.stopPropagation()}
          className="fixed z-[10000] w-44 rounded-lg border border-sky-400/40 bg-[#0b1f3d]/95 p-1 text-xs shadow-2xl backdrop-blur-xl"
        >
          <button
            type="button"
            onClick={() => {
              openNode(ctxMenu.node);
              setCtxMenu(null);
            }}
            className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left hover:bg-sky-500/25"
          >
            {cwd === 'abanto://trash' ? 'Restore' : 'Open'}
          </button>
          <button
            type="button"
            onClick={() => {
              setClipboard({
                op: 'cut',
                uri: ctxMenu.node.uri,
                kind: ctxMenu.node.kind,
                name: ctxMenu.node.name,
                content: ctxMenu.node.content,
              });
              setCtxMenu(null);
            }}
            className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left hover:bg-sky-500/25"
          >
            Cut
          </button>
          <button
            type="button"
            onClick={() => {
              setClipboard({
                op: 'copy',
                uri: ctxMenu.node.uri,
                kind: ctxMenu.node.kind,
                name: ctxMenu.node.name,
                content: ctxMenu.node.content,
              });
              setCtxMenu(null);
            }}
            className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left hover:bg-sky-500/25"
          >
            Copy
          </button>
          <button
            type="button"
            onClick={() => {
              setRenameTarget(ctxMenu.node);
              setRenameValue(ctxMenu.node.name);
              setCtxMenu(null);
            }}
            className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left hover:bg-sky-500/25"
          >
            Rename
          </button>
          {ctxMenu.node.name.toLowerCase().endsWith('.aep') && (
            <button
              type="button"
              onClick={() => {
                sendToDesktop(ctxMenu.node);
                setCtxMenu(null);
              }}
              className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-sky-300 hover:bg-sky-500/25"
            >
              Send to Desktop
            </button>
          )}
          <div className="my-1 border-t border-white/10" />
          <button
            type="button"
            onClick={() => {
              moveNodeToTrash(ctxMenu.node);
              setCtxMenu(null);
            }}
            className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-rose-300 hover:bg-rose-500/20"
          >
            Delete
          </button>
        </div>
      )}
    </div>
  );
};
