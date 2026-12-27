import { useEffect, useMemo, useRef, useState } from "react";
import { Box, Check, Loader2, MonitorSmartphone, RotateCcw, Search, X } from "lucide-react";
import { api } from "../api/client";
import type {
  DeviceIconCatalogItem,
  DeviceIconCatalogResponse,
  DeviceIconCatalogSource,
  DeviceIconOverrideTarget,
} from "../types";
import type { Device } from "../utils/deviceCenter";
import { DeviceIcon } from "./DeviceIcon";
import { Modal } from "./Modal";

interface DeviceIconPickerModalProps {
  device: Device | null;
  onClose: () => void;
  onSaved: (message: string) => void;
}

const SOURCE_LABELS: Record<DeviceIconCatalogItem["source"], string> = {
  app: "应用",
  ui: "Ubiquiti",
  unifi: "UniFi",
};

function targetForDevice(device: Device): DeviceIconOverrideTarget | null {
  if (device.kind === "container") {
    if (!device.container_host || !device.name) return null;
    return {
      kind: "container",
      container_host: device.container_host,
      container_name: device.name,
    };
  }
  if (!device.ip) return null;
  return { kind: "device", ip: device.ip };
}

export function DeviceIconPickerModal({ device, onClose, onSaved }: DeviceIconPickerModalProps) {
  const [source, setSource] = useState<DeviceIconCatalogSource>("all");
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [catalog, setCatalog] = useState<DeviceIconCatalogResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [selectedUrl, setSelectedUrl] = useState("");
  const reqSeq = useRef(0);

  // Reset state whenever modal opens for a new device/container.
  useEffect(() => {
    if (!device) return;
    setSource(device.kind === "container" ? "app" : "all");
    setQuery("");
    setDebouncedQuery("");
    setSelectedUrl(device.device_icon_url?.trim() || "");
    setError("");
  }, [device]);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQuery(query.trim()), 200);
    return () => window.clearTimeout(timer);
  }, [query]);

  useEffect(() => {
    if (!device) return;
    const seq = ++reqSeq.current;
    setLoading(true);
    setError("");
    api
      .getDeviceIconCatalog({ source, q: debouncedQuery, limit: 48 })
      .then((res) => {
        if (seq === reqSeq.current) {
          setCatalog(res);
        }
      })
      .catch((e) => {
        if (seq === reqSeq.current) {
          setError(e instanceof Error ? e.message : "图标库加载失败");
        }
      })
      .finally(() => {
        if (seq === reqSeq.current) {
          setLoading(false);
        }
      });
  }, [device, source, debouncedQuery]);

  const target = useMemo(() => (device ? targetForDevice(device) : null), [device]);

  if (!device) return null;

  const isContainer = device.kind === "container";
  const FallbackIcon = isContainer ? Box : MonitorSmartphone;
  const unifiAvailable = Boolean(catalog?.sources?.unifi?.available);
  const items = catalog?.items ?? [];
  const currentUrl = device.device_icon_url?.trim() || "";
  const previewUrl = selectedUrl || currentUrl;

  const tabs: { key: DeviceIconCatalogSource; label: string; count?: number }[] = [
    { key: "all", label: "全部" },
    { key: "app", label: "Docker 与应用", count: catalog?.sources?.app?.count },
    { key: "ui", label: "Ubiquiti 硬件", count: catalog?.sources?.ui?.count },
    ...(unifiAvailable
      ? [{ key: "unifi" as const, label: "UniFi 指纹库", count: catalog?.sources?.unifi?.count }]
      : []),
  ];

  async function handleSave() {
    if (!target || !selectedUrl || saving) return;
    setSaving(true);
    setError("");
    try {
      await api.setDeviceIconOverride({ ...target, icon_url: selectedUrl });
      onSaved("已更新图标");
    } catch (e) {
      setError(e instanceof Error ? e.message : "保存图标失败");
    } finally {
      setSaving(false);
    }
  }

  async function handleReset() {
    if (!target || saving) return;
    setSaving(true);
    setError("");
    try {
      await api.deleteDeviceIconOverride(target);
      onSaved("已恢复默认图标");
    } catch (e) {
      setError(e instanceof Error ? e.message : "恢复默认图标失败");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open={Boolean(device)}
      title={isContainer ? "更换容器图标" : "更换设备图标"}
      onClose={() => {
        if (!saving) onClose();
      }}
      maxWidth="max-w-2xl"
    >
      <div className="space-y-4">
        {/* Target header + live preview */}
        <div
          className="flex items-center justify-between gap-3 rounded-xl px-3.5 py-2.5"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex items-center justify-center w-10 h-10 shrink-0">
              <DeviceIcon
                iconUrl={previewUrl}
                alt={device.name}
                size={38}
                fallback={<FallbackIcon size={20} style={{ color: "var(--text-secondary)" }} />}
              />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="font-semibold text-[13.5px] truncate">{device.name}</span>
                <span
                  className="px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0"
                  style={{
                    background: isContainer ? "var(--accent-soft)" : "var(--chip)",
                    color: isContainer ? "var(--accent)" : "var(--text-secondary)",
                  }}
                >
                  {isContainer ? "Docker 容器" : "物理设备"}
                </span>
                {device.icon_custom && (
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0"
                    style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                  >
                    已自定义
                  </span>
                )}
              </div>
              <div className="mono text-[11px] truncate mt-0.5" style={{ color: "var(--text-secondary)" }}>
                {isContainer
                  ? `${device.container_host || "-"} · ${device.name}${device.ip ? ` (${device.ip})` : ""}`
                  : device.ip || device.mac || "-"}
              </div>
            </div>
          </div>
        </div>

        {/* Source tabs + search */}
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="图标来源">
            {tabs.map((tab) => {
              const active = source === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  className="pg-source-chip"
                  data-active={active ? "true" : "false"}
                  onClick={() => setSource(tab.key)}
                >
                  <span>{tab.label}</span>
                  {typeof tab.count === "number" && tab.count > 0 && (
                    <span className="mono text-[10px] opacity-75">{tab.count}</span>
                  )}
                </button>
              );
            })}
          </div>

          <div className="relative">
            <Search
              size={15}
              className="absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              style={{ color: "var(--text-muted)" }}
            />
            <input
              className="pp-input w-full !pl-9 !pr-8 text-xs"
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索应用或硬件，如 flaresolverr、qbittorrent、emby、cloud gateway、proxmox、sonos…"
              aria-label="搜索图标"
              autoFocus
            />
            {query && (
              <button
                type="button"
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-0.5 rounded bg-transparent border-0 cursor-pointer"
                style={{ color: "var(--text-muted)" }}
                onClick={() => setQuery("")}
                aria-label="清空搜索"
              >
                <X size={14} />
              </button>
            )}
          </div>
        </div>

        {error && (
          <p role="alert" className="text-xs px-3 py-2 rounded-lg" style={{ background: "var(--critical-soft)", color: "var(--critical-ink)" }}>
            {error}
          </p>
        )}

        {/* Icon grid */}
        <div className="min-h-[260px] max-h-[380px] overflow-y-auto pr-1">
          {loading && items.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-14 gap-2 text-xs" style={{ color: "var(--text-secondary)" }}>
              <Loader2 size={20} className="animate-spin" />
              <span>正在加载图标目录…</span>
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-14 gap-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
              <span>未找到匹配的图标</span>
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                试试切换来源或输入英文型号/应用名（如 docker、gateway、synology）
              </span>
            </div>
          ) : (
            <>
              <div className="flex items-center justify-between text-[11px] mb-2" style={{ color: "var(--text-muted)" }}>
                <span>
                  {debouncedQuery
                    ? `找到 ${catalog?.total_matched ?? items.length} 项匹配，展示前 ${items.length} 项`
                    : `精选推荐（共 ${items.length} 项）`}
                </span>
                {loading && (
                  <span className="inline-flex items-center gap-1">
                    <Loader2 size={11} className="animate-spin" />更新中
                  </span>
                )}
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2">
                {items.map((item) => {
                  const selected = selectedUrl === item.icon_url;
                  return (
                    <button
                      key={`${item.source}:${item.id}`}
                      type="button"
                      onClick={() => setSelectedUrl(item.icon_url)}
                      aria-pressed={selected}
                      className="group relative flex flex-col items-center text-center gap-1.5 p-2.5 rounded-xl cursor-pointer transition"
                      style={{
                        background: selected ? "var(--accent-soft)" : "var(--surface-2)",
                        border: `1px solid ${selected ? "var(--accent)" : "var(--border)"}`,
                      }}
                      title={`${item.name}${item.subtitle ? ` · ${item.subtitle}` : ""}`}
                    >
                      {selected && (
                        <span
                          className="absolute top-1.5 right-1.5 w-4 h-4 rounded-full flex items-center justify-center"
                          style={{ background: "var(--accent)", color: "#fff" }}
                        >
                          <Check size={10} strokeWidth={3} />
                        </span>
                      )}
                      <div className="h-11 flex items-center justify-center">
                        <DeviceIcon iconUrl={item.icon_url} alt={item.name} size={40} />
                      </div>
                      <div className="w-full min-w-0">
                        <div className="text-[11.5px] font-medium truncate" style={{ color: "var(--text-primary)" }}>
                          {item.name}
                        </div>
                        <div className="flex items-center justify-center gap-1 mt-0.5 text-[10px]" style={{ color: "var(--text-muted)" }}>
                          <span
                            className="px-1 py-0 rounded shrink-0 whitespace-nowrap"
                            style={{ background: "var(--surface-1)", color: "var(--text-secondary)" }}
                          >
                            {SOURCE_LABELS[item.source]}
                          </span>
                          {item.subtitle && <span className="truncate">{item.subtitle}</span>}
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </>
          )}
        </div>

        {/* Footer actions */}
        <div
          className="flex flex-wrap items-center justify-between gap-2 pt-3"
          style={{ borderTop: "1px solid var(--border)" }}
        >
          <button
            type="button"
            className="pp-btn text-xs"
            disabled={saving || !target}
            onClick={() => void handleReset()}
            title="清除自定义图标，恢复自动识别或默认图标"
          >
            <RotateCcw size={13} />
            恢复默认
          </button>
          <div className="flex items-center gap-2">
            <button type="button" className="pp-btn text-xs" disabled={saving} onClick={onClose}>
              取消
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-primary text-xs"
              disabled={saving || !target || !selectedUrl || selectedUrl === currentUrl}
              onClick={() => void handleSave()}
            >
              {saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
              保存应用
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}
