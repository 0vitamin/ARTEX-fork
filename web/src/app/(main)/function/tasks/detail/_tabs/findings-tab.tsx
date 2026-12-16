"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowDownIcon, ArrowUpIcon, ArrowUpRightIcon, ChevronRightIcon, LayersIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

type FindingSortField = "time";

const FINDING_SORT_FIELDS: readonly FindingSortField[] = ["time"];
const FINDING_SORT_PREFERENCE_KEY = "artex_task_findings_sort";

function findingLabel(finding: Finding): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return "未分类";
}

const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function Row({
  f,
  contextTaskId,
  onStatus,
  selectable,
  selected,
  onSelect,
}: {
  f: Finding;
  contextTaskId: string;
  onStatus: (f: Finding, next: FindingStatus) => void;
  selectable: boolean;
  selected: boolean;
  onSelect: (id: string, checked: boolean) => void;
}) {
  const [open, setOpen] = React.useState(false);
  return (
    <div className="border-b last:border-b-0">
      <div className="flex w-full items-center gap-3 px-4 py-3 text-sm hover:bg-accent/40">
        {selectable && (
          <Checkbox
            checked={selected}
            onCheckedChange={(v) => onSelect(f.id, v === true)}
            aria-label={`选择漏洞 ${findingLabel(f)}`}
            className="shrink-0"
          />
        )}
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          className="flex min-w-0 flex-1 items-center gap-3 text-left"
        >
          <ChevronRightIcon
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <StatusBadge domain="severity" value={f.severity} dot />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate font-medium">{findingLabel(f)}</span>
              {f.inherited && f.source_task_id && (
                <Badge variant="outline" className="shrink-0">
                  来源 #{f.source_task_id} · 只读
                </Badge>
              )}
            </div>
            <span className="truncate text-xs text-muted-foreground">{f.summary}</span>
          </div>
        </button>
        <Badge variant="outline">流量证据 {f.traffic_count ?? 0} 条</Badge>
        {f.assets && f.assets.length > 0 && (
          <div className="hidden shrink-0 flex-wrap justify-end gap-1 sm:flex">
            {f.assets.slice(0, 2).map((a) => (
              <code
                key={a.id}
                className="max-w-[10rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                title={`${a.type} · ${a.label}`}
              >
                {a.label}
              </code>
            ))}
            {f.assets.length > 2 && <span className="text-xs text-muted-foreground">+{f.assets.length - 2}</span>}
          </div>
        )}
        {f.finding_id && !f.inherited ? (
          <Select value={f.status} onValueChange={(v) => onStatus(f, v as FindingStatus)}>
            <SelectTrigger size="sm" className="h-7 w-28 shrink-0 border-none px-1 shadow-none focus-visible:ring-0">
              <StatusBadge domain="finding" value={f.status} dot />
            </SelectTrigger>
            <SelectContent position="popper" align="end">
              <SelectGroup>
                {FINDING_STATUSES.map((st) => (
                  <SelectItem key={st} value={st}>
                    {statusMeta("finding", st).label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        ) : (
          <StatusBadge domain="finding" value={f.status} dot />
        )}
        <span className="hidden shrink-0 text-xs text-muted-foreground md:block">
          {new Date(f.ts).toLocaleString("zh-CN")}
        </span>
        {f.finding_id && (
          <Link
            href={
              f.inherited
                ? `/function/findings/detail?id=${f.finding_id}&context_task=${contextTaskId}`
                : `/function/findings/detail?id=${f.finding_id}`
            }
            className="text-muted-foreground hover:text-primary inline-flex shrink-0 items-center gap-0.5 text-xs"
            title="查看漏洞详情"
          >
            详情
            <ArrowUpRightIcon className="size-3" />
          </Link>
        )}
      </div>
      {open && (
        <div className="bg-muted/30 px-4 pb-4 pl-11">
          <div className="mb-1 text-xs font-medium text-muted-foreground">证据 / PoC</div>
          <pre className="overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap">
            {f.evidence}
          </pre>
        </div>
      )}
    </div>
  );
}

export function FindingsTab({ taskId }: { taskId: string }) {
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    FINDING_SORT_PREFERENCE_KEY,
    FINDING_SORT_FIELDS,
    "time",
    "desc",
  );

  React.useEffect(() => {
    let active = true;
    const load = () => {
      api
        .findings(taskId)
        .then((fs) => {
          if (active) setFindings(fs);
        })
        .catch(() => {
          // Keep the last successful snapshot during transient refresh failures.
        });
    };
    load();
    const t = setInterval(load, 3000);
    return () => {
      active = false;
      clearInterval(t);
    };
  }, [taskId]);

  const onStatus = React.useCallback(async (f: Finding, next: FindingStatus) => {
    if (f.inherited || !f.finding_id || next === f.status) return;
    const prev = f.status;
    setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: next } : x)));
    try {
      await api.setFindingStatus(f.finding_id, next);
      toast.success(`已标记为「${statusMeta("finding", next).label}」`);
    } catch (e) {
      setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: prev } : x)));
      toast.error("更新失败：" + (e as Error).message);
    }
  }, []);

  // 组合拳：只选本任务的真实漏洞（finding_id 存在且非 inherited）。
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(new Set());
  const [comboOpen, setComboOpen] = React.useState(false);
  const [comboDescription, setComboDescription] = React.useState("");
  const [comboSubmitting, setComboSubmitting] = React.useState(false);

  const toggleSelect = React.useCallback((id: string, checked: boolean) => {
    setSelectedIds((cur) => {
      const next = new Set(cur);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  async function submitCombo() {
    if (comboSubmitting || !comboDescription.trim() || selectedIds.size < 2) return;
    setComboSubmitting(true);
    try {
      const ids = findings
        .filter((f) => selectedIds.has(f.id) && f.finding_id && !f.inherited)
        .map((f) => f.finding_id as string);
      const result = await api.comboDeepenFinding(taskId, ids, comboDescription.trim());
      toast.success(
        result.queued
          ? `组合拳意图 #${result.intent_id} 已进入任务队列（关联 ${result.linked_count} 个漏洞）`
          : `已创建组合拳意图 #${result.intent_id}（关联 ${result.linked_count} 个漏洞）`,
      );
      setSelectedIds(new Set());
      setComboOpen(false);
      setComboDescription("");
    } catch (e) {
      toast.error("组合拳提交失败：" + (e as Error).message);
    } finally {
      setComboSubmitting(false);
    }
  }

  const items = findings
    .filter((f) => f.task_id === taskId || f.inherited)
    .sort((a, b) => {
      const compared = Date.parse(a.ts) - Date.parse(b.ts);
      if (compared !== 0) return sortPreference.direction === "asc" ? compared : -compared;
      return b.id.localeCompare(a.id, undefined, { numeric: true });
    });

  return (
    <>
    <Card className="overflow-hidden py-0">
      <CardContent className="px-0">
        <div className="flex items-center border-b px-4 py-2 text-xs text-muted-foreground">
          <span className="min-w-0 flex-1">漏洞</span>
          <Button
            size="sm"
            variant="outline"
            className="mr-3 h-7 shrink-0 gap-1"
            disabled={selectedIds.size < 2}
            title="选中至少 2 个本任务漏洞，派生一个组合拳深入意图"
            onClick={() => {
              setComboDescription("");
              setComboOpen(true);
            }}
          >
            <LayersIcon className="size-3.5" />
            组合拳{selectedIds.size >= 2 ? `（${selectedIds.size}）` : ""}
          </Button>
          <button
            type="button"
            className="inline-flex items-center gap-1 outline-none focus-visible:underline"
            aria-label={`发现时间当前${sortPreference.direction === "asc" ? "正序" : "倒序"}，点击切换排序方向`}
            onClick={() =>
              setSortPreference((current) => ({
                field: "time",
                direction: current.direction === "asc" ? "desc" : "asc",
              }))
            }
          >
            <span>发现时间</span>
            {sortPreference.direction === "asc" ? (
              <ArrowUpIcon className="size-3.5" />
            ) : (
              <ArrowDownIcon className="size-3.5" />
            )}
          </button>
        </div>
        {items.map((f) => (
          <Row
            key={f.id}
            f={f}
            contextTaskId={taskId}
            onStatus={onStatus}
            selectable={!!f.finding_id && !f.inherited}
            selected={selectedIds.has(f.id)}
            onSelect={toggleSelect}
          />
        ))}
        {items.length === 0 && (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">本任务及直接关联任务暂无确认发现。</p>
        )}
      </CardContent>
    </Card>
      <Dialog
        open={comboOpen}
        onOpenChange={(open) => {
          if (open || comboSubmitting) return;
          setComboOpen(false);
          setComboDescription("");
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>组合拳深挖</DialogTitle>
            <DialogDescription className="break-words">
              将选中的 {selectedIds.size} 个本任务漏洞共同派生为一个优先级 10 的深入意图，
              让规划者综合这些漏洞的线索寻找交叉利用 / 联动路径，而非在每个漏洞上原地重复深挖。
              新意图仅锚定本任务的资产，不会跨任务、不会使用继承的只读漏洞。
            </DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="finding-combo-description">战术描述</FieldLabel>
              <Textarea
                id="finding-combo-description"
                value={comboDescription}
                onChange={(event) => setComboDescription(event.target.value)}
                maxLength={4000}
                placeholder="描述这些漏洞如何组合利用、期望验证的联动路径或目标"
                disabled={comboSubmitting}
              />
              <FieldDescription className="flex justify-between gap-3">
                <span>新意图会继承所有选中漏洞的资产锚点（取并集）。</span>
                <span className="shrink-0 tabular-nums">{comboDescription.length} / 4000</span>
              </FieldDescription>
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                setComboOpen(false);
                setComboDescription("");
              }}
              disabled={comboSubmitting}
            >
              取消
            </Button>
            <Button onClick={submitCombo} disabled={comboSubmitting || !comboDescription.trim()}>
              {comboSubmitting && <Spinner data-icon="inline-start" />}
              创建组合拳意图
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
