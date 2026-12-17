"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, Loader2Icon, PlayIcon, ShieldAlertIcon, SquareIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus, Severity } from "@/lib/types";

import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const SEVERITY_LABEL: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
};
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

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN");
}

// FieldRow is one label/value line in the right-hand status panel.
function confidenceBarClass(label?: string) {
  switch (label) {
    case "sufficient":
      return "bg-emerald-500";
    case "questionable":
      return "bg-amber-500";
    case "low":
      return "bg-orange-500";
    case "likely_false":
      return "bg-rose-500";
    default:
      return "bg-muted-foreground/40";
  }
}

/** 置信说明是 Markdown 长文，默认折叠到 11rem，点开看全文。 */
function CollapsibleMarkdown({ text }: { text: string }) {
  const [open, setOpen] = React.useState(false);
  const isLong = text.length > 700 || text.split("\n").length > 14;
  if (!isLong) return <Markdown text={text} />;
  return (
    <div className="min-w-0">
      <div className={open ? "" : "relative max-h-44 overflow-hidden"}>
        <Markdown text={text} />
        {!open && (
          <div className="pointer-events-none absolute inset-x-0 bottom-0 h-12 bg-gradient-to-t from-card to-transparent" />
        )}
      </div>
      <Button size="sm" variant="ghost" className="mt-1 h-7 px-2 text-xs" onClick={() => setOpen(!open)}>
        {open ? "收起" : "展开全文"}
      </Button>
    </div>
  );
}

type VerdictBlock = { label: string; icon: string; tone: string; hint: string; body: string };

const VERDICT_SECTIONS: { title: string; icon: string; tone: string; hint: string }[] = [
  { title: "已证实", icon: "✅", tone: "border-emerald-500/40 bg-emerald-500/[0.07]", hint: "复核到的事实" },
  { title: "未证实", icon: "❓", tone: "border-amber-500/40 bg-amber-500/[0.07]", hint: "断言但没验证" },
  { title: "判定建议", icon: "⚠️", tone: "border-sky-500/40 bg-sky-500/[0.07]", hint: "重复 / 等级 / 复核重点" },
  { title: "检查表", icon: "📋", tone: "border-slate-500/40 bg-slate-500/[0.07]", hint: "代码按勾选算分，不靠 AI 估" },
];

/** 把评判结论按 ### 标题拆块。少于两块说明是老格式(自由发挥)，返回 null 交给兜底渲染。 */
function splitVerdict(text: string): VerdictBlock[] | null {
  const raw: { head: string; body: string[] }[] = [];
  const pre: string[] = [];
  let cur: { head: string; body: string[] } | null = null;
  for (const ln of text.split(/\r?\n/)) {
    const m = /^###\s+(.+)$/.exec(ln.trim());
    if (m) {
      if (cur) raw.push(cur);
      cur = { head: m[1], body: [] };
    } else if (cur) {
      cur.body.push(ln);
    } else {
      pre.push(ln);
    }
  }
  if (cur) raw.push(cur);
  if (raw.length < 2) return null;
  const preText = pre.join("\n").trim();
  if (preText) raw.unshift({ head: "总述", body: [preText] });
  return raw.map((b) => {
    const hit = VERDICT_SECTIONS.find((s) => b.head.includes(s.title));
    return {
      label: hit ? hit.title : b.head,
      icon: hit ? hit.icon : "•",
      tone: hit ? hit.tone : "border-border bg-muted/30",
      hint: hit ? hit.hint : "",
      body: b.body.join("\n").trim(),
    };
  });
}

/** 评判结论：三段式渲染(已证实/未证实/判定建议各一张小卡)，老数据回退成折叠长文。 */
function VerdictNote({ text }: { text: string }) {
  const [open, setOpen] = React.useState(false);
  const blocks = React.useMemo(() => splitVerdict(text), [text]);
  if (!blocks) return <CollapsibleMarkdown text={text} />;
  const isLong = text.length > 700 || text.split("\n").length > 16;
  const shown = open || !isLong ? blocks : blocks.slice(0, 2);
  return (
    <div className="space-y-2">
      {shown.map((b, i) => (
        <div key={i} className={"min-w-0 rounded-md border px-2.5 py-2 " + b.tone}>
          <div className="mb-1 flex items-center gap-1.5 text-xs font-medium">
            <span>{b.icon}</span>
            <span>{b.label}</span>
            {b.hint && <span className="text-[11px] font-normal text-muted-foreground">· {b.hint}</span>}
          </div>
          <div className="text-xs leading-relaxed [&_li]:my-0.5 [&_p]:my-0 [&_ul]:my-0 [&_ul]:pl-4">
            <Markdown text={b.body || "无"} />
          </div>
        </div>
      ))}
      {isLong && (
        <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" onClick={() => setOpen(!open)}>
          {open ? "收起" : `展开其余 ${blocks.length - shown.length} 块`}
        </Button>
      )}
    </div>
  );
}

function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

// reportStateBadge renders the report writing lifecycle state: writing (with
// elapsed time), paused, done. Returns null for '' / none so nothing renders.
function reportStateBadge(state?: string, startedAt?: string) {
  if (!state) return null;
  if (state === "writing") {
    let elapsed = "";
    if (startedAt) {
      const mins = Math.max(0, Math.round((Date.now() - new Date(startedAt).getTime()) / 60000));
      if (Number.isFinite(mins)) elapsed = ` · 已用时 ${mins} 分钟`;
    }
    return (
      <Badge variant="secondary" className="gap-1">
        <Loader2Icon className="size-3 animate-spin" /> 报告撰写中{elapsed}
      </Badge>
    );
  }
  if (state === "paused") {
    return (
      <Badge variant="outline" className="gap-1 text-amber-600">
        <SquareIcon className="size-3" /> 报告撰写已暂停（超时/手动）
      </Badge>
    );
  }
  if (state === "done") {
    return <Badge variant="outline" className="gap-1 text-emerald-600">报告已生成</Badge>;
  }
  return null;
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => setFinding(f))
      .catch(() => setFinding(null))
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(`严重等级已改为「${statusMeta("severity", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(`处理状态已改为「${statusMeta("finding", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  const [reportBusy, setReportBusy] = React.useState(false);

  const pauseReport = React.useCallback(async () => {
    if (!finding || finding.inherited || reportBusy) return;
    setReportBusy(true);
    try {
      const r = await api.pauseReport(id);
      setFinding((cur) => (cur ? { ...cur, report_state: r.report_state } : cur));
      toast.success("已暂停报告撰写");
    } catch (e) {
      toast.error("暂停失败：" + (e as Error).message);
    } finally {
      setReportBusy(false);
    }
  }, [finding, id, reportBusy]);

  const resumeReport = React.useCallback(async () => {
    if (!finding || finding.inherited || reportBusy) return;
    setReportBusy(true);
    try {
      const r = await api.resumeReport(id);
      setFinding((cur) => (cur ? { ...cur, report_state: r.report_state } : cur));
      toast.success("已触发报告重写");
      load();
    } catch (e) {
      toast.error("恢复失败：" + (e as Error).message);
    } finally {
      setReportBusy(false);
    }
  }, [finding, id, reportBusy, load]);

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `未找到发现 ${id}` : "加载中…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/findings">
              <ArrowLeftIcon /> 返回发现列表
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || "未分类";

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/findings">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          {finding.confidence_judged ? (
            <StatusBadge domain="confidence" value={finding.confidence_label ?? "sufficient"} dot />
          ) : (
            <Badge variant="outline">待评判</Badge>
          )}
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">来源任务 #{finding.source_task_id} · 只读</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">概览</TabsTrigger>
          <TabsTrigger value="lineage">链路图</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {/* 概览：左（摘要 + 证据）/ 右（状态区） */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid gap-4 lg:grid-cols-3">
            {/* 左栏 */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              {/* 同型归并：重复条目不进报告，证据留着能拆 */}
              {finding.canonical_id ? (
                <Card className="border-amber-500/40 bg-amber-500/[0.06]">
                  <CardContent className="flex flex-wrap items-center gap-2 py-3 text-sm">
                    <span className="font-medium text-amber-600 dark:text-amber-400">重复条目</span>
                    <span className="text-muted-foreground">
                      与
                      <Link className="mx-1 underline hover:text-foreground" href={`/function/findings/detail?id=${finding.canonical_id}`}>
                        #{finding.canonical_id}
                      </Link>
                      属同型（同类别 + 同主域），报告只写主条目，这条仅作影响面证据。
                    </span>
                  </CardContent>
                </Card>
              ) : null}
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">摘要</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.summary || "（无摘要）"}</p>
                </CardContent>
              </Card>
              {/* 定级依据：severity 按证据算出来，不是谁拍的；原值保留、缺什么写清楚 */}
              {(finding.cvss_score || finding.severity_reason || (finding.severity_missing?.length ?? 0) > 0) && (
                <Card>
                  <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
                    <CardTitle className="text-sm">定级依据 · CVSS 3.1</CardTitle>
                    <div className="flex items-center gap-2">
                      {typeof finding.cvss_score === "number" && finding.cvss_score > 0 && (
                        <span className="font-mono text-xs tabular-nums text-muted-foreground">
                          {finding.cvss_score.toFixed(1)} 分
                        </span>
                      )}
                      <StatusBadge domain="severity" value={finding.severity} dot />
                    </div>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-2.5">
                    {finding.original_severity && finding.original_severity !== finding.severity && (
                      <Alert>
                        <AlertDescription>
                          上报时判为「{SEVERITY_LABEL[finding.original_severity] ?? finding.original_severity}」，
                          按证据实算已降为「{SEVERITY_LABEL[finding.severity] ?? finding.severity}」。
                        </AlertDescription>
                      </Alert>
                    )}
                    {finding.severity_reason && (
                      <ul className="flex flex-col gap-1 text-xs text-muted-foreground">
                        {finding.severity_reason
                          .split("；")
                          .filter(Boolean)
                          .map((r, i) => (
                            <li key={i}>· {r}</li>
                          ))}
                      </ul>
                    )}
                    {(finding.severity_missing?.length ?? 0) > 0 && (
                      <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2">
                        <p className="mb-1 text-xs font-medium text-amber-600 dark:text-amber-400">
                          想升级还缺这些证据
                        </p>
                        <ul className="flex flex-col gap-0.5 text-xs text-muted-foreground">
                          {finding.severity_missing!.map((m, i) => (
                            <li key={i}>· {m}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {finding.cvss_vector && (
                      <code className="break-all rounded bg-muted px-2 py-1 font-mono text-[11px] text-muted-foreground">
                        {finding.cvss_vector}
                      </code>
                    )}
                  </CardContent>
                </Card>
              )}
              {/* 前置评判置信：AI 证据评估，非定论；低置信只提示人工复核，不改等级/不判误报 */}
              {finding.confidence_judged && (
                <Card>
                  <CardHeader className="flex flex-row items-center justify-between gap-2">
                    <CardTitle className="text-sm">前置评判 · 置信评估</CardTitle>
                    <StatusBadge domain="confidence" value={finding.confidence_label!} dot />
                  </CardHeader>
                  <CardContent className="flex flex-col gap-2.5">
                    {typeof finding.confidence_score === "number" && (
                      <div className="flex items-center gap-2.5">
                        <div className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-full bg-muted">
                          <div
                            className={"h-full rounded-full transition-all " + confidenceBarClass(finding.confidence_label)}
                            style={{ width: Math.max(2, Math.min(100, finding.confidence_score * 100)) + "%" }}
                          />
                        </div>
                        <span className="shrink-0 font-mono text-xs tabular-nums text-muted-foreground">
                          {finding.confidence_score.toFixed(2)}
                          <span className="text-muted-foreground/60"> / 1.00</span>
                        </span>
                      </div>
                    )}
                    {finding.confidence_note && <VerdictNote text={finding.confidence_note} />}
                    {["questionable", "low", "likely_false"].includes(finding.confidence_label!) && (
                      <Alert>
                        <AlertDescription>
                          该漏洞置信偏低，需人工复核后再决定是否提交/定级。AI 的评估不自动判定误报，也不修改严重等级。
                        </AlertDescription>
                      </Alert>
                    )}
                  </CardContent>
                </Card>
              )}
              <FindingRetestPanel key={id} findingId={id} readOnly={finding.inherited} onCompleted={load} />
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">证据 / PoC</CardTitle>
                </CardHeader>
                <CardContent>
                  {finding.evidence ? (
                    <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {finding.evidence}
                    </pre>
                  ) : (
                    <p className="text-sm text-muted-foreground">（无证据）</p>
                  )}
                </CardContent>
              </Card>
              <FindingTrafficPanel
                key={id}
                findingId={id}
                contextTask={contextTaskId || undefined}
                readOnly={finding.inherited}
                onChanged={load}
              />
              {/* 证据下方：详细报告(Markdown 渲染) */}
              <Card>
                <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
                  <CardTitle className="text-sm">详细报告</CardTitle>
                  <div className="flex items-center gap-2">
                    {reportStateBadge(finding.report_state, finding.report_started_at)}
                    {!finding.inherited && finding.report_state === "writing" && (
                      <Button size="sm" variant="outline" onClick={pauseReport} disabled={reportBusy}>
                        {reportBusy ? <Loader2Icon className="animate-spin" /> : <SquareIcon />}
                        暂停撰写
                      </Button>
                    )}
                    {!finding.inherited && finding.report_state === "paused" && (
                      <Button size="sm" variant="outline" onClick={resumeReport} disabled={reportBusy}>
                        {reportBusy ? <Loader2Icon className="animate-spin" /> : <PlayIcon />}
                        恢复撰写
                      </Button>
                    )}
                    {finding.report && <CopyButton text={finding.report} successMessage="已复制详细报告" />}
                  </div>
                </CardHeader>
                <CardContent>
                  {finding.report_stale ? (
                    <Alert>
                      <AlertDescription>流量证据已变更，详细报告待更新。</AlertDescription>
                    </Alert>
                  ) : null}
                  {finding.report ? (
                    <Markdown text={finding.report} />
                  ) : (
                    <p className="text-sm text-muted-foreground">暂无详细报告。</p>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* 右栏：状态区 */}
            <Card className="h-fit lg:sticky lg:top-24">
              <CardHeader>
                <CardTitle className="text-sm">状态</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {/* 漏洞 ID */}
                <FieldRow label="漏洞 ID">
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                    #{finding.id}
                  </code>
                </FieldRow>

                {/* 严重等级 */}
                <FieldRow label="严重等级">
                  {finding.inherited ? (
                    <StatusBadge domain="severity" value={finding.severity} dot />
                  ) : (
                    <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="severity" value={finding.severity} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {SEVERITIES.map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {statusMeta("severity", sv).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 处理状态 */}
                <FieldRow label="处理状态">
                  {finding.inherited ? (
                    <StatusBadge domain="finding" value={finding.status} dot />
                  ) : (
                    <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="finding" value={finding.status} dot />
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
                  )}
                </FieldRow>

                {/* 漏洞类型 */}
                <FieldRow label="漏洞类型">
                  {finding.vulnclass ? (
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 涉及资产 */}
                <FieldRow label="涉及资产">
                  {finding.assets && finding.assets.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.assets.map((a) => (
                        <code
                          key={a.id}
                          className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                          title={`${a.type} · ${a.label}`}
                        >
                          {a.label}
                        </code>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 所属任务 */}
                <FieldRow label="所属任务">
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${finding.task_id}`}
                      className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                      title={finding.task_description}
                    >
                      <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">—（任务已删除）</span>
                  )}
                </FieldRow>

                {/* 发现时间 */}
                <FieldRow label="发现时间">
                  <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                </FieldRow>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
