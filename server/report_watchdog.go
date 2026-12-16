package server

import (
	"context"
	"log"
	"time"
)

// reportWatchdog 周期性把「撰写超时且报告仍为空」的 finding 置为 paused，
// 并取消其绑定的 reporter triggered run，防止 LLM 卡死导致报告永远写不出。
//
// 阈值与轮询周期可配（Server 上的字段，测试可改秒级）。DB 写操作用
// PauseStaleReportWriting 的条件 UPDATE 保证幂等与并发安全；取消会话是
// 尽力而为：拿不到 session key 就只标记 paused（如实降级，不假装取消成功）。
type reportWatchdog struct {
	s *Server
}

const (
	defaultReportWatchdogTick   = 60 * time.Second
	defaultReportWritingTimeout = 20 * time.Minute
)

// Run blocks until ctx is cancelled. An immediate first sweep shortens the
// time to first detection after a restart without a separate warm-up.
func (wd *reportWatchdog) Run(ctx context.Context) {
	tick := wd.s.reportWatchdogTick
	if tick <= 0 {
		tick = defaultReportWatchdogTick
	}
	wd.sweep()
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			wd.sweep()
		}
	}
}

func (wd *reportWatchdog) sweep() {
	timeout := wd.s.reportWritingTimeout
	if timeout <= 0 {
		timeout = defaultReportWritingTimeout
	}
	paused, err := wd.s.m.pg.PauseStaleReportWriting(timeout, time.Now())
	if err != nil {
		log.Printf("[report-watchdog] sweep failed: %v", err)
		return
	}
	if len(paused) == 0 {
		return
	}
	// 精确取消：按被暂停 finding 绑定的会话 id 取消对应 reporter run。
	if keys, e := wd.s.m.pg.ReportSessionKeys(paused); e != nil {
		log.Printf("[report-watchdog] resolve sessions failed: %v", e)
	} else {
		for _, id := range keys {
			wd.s.cancelConversation(id)
			log.Printf("[report-watchdog] cancelled reporter session %d", id)
		}
	}
	log.Printf("[report-watchdog] paused %d stale writing finding(s): %v", len(paused), paused)
}
