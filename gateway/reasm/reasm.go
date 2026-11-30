// Package reasm 窄带卫星链路网关的分片重组与检查模块。
//
// 设计要点:
//   - 重叠分片按"对端主机系统"的规矩取舍(先到/后到/偏移优先),
//     保证网关拼出来的内容和主机自己拼的逐字节一致;
//   - 重叠区内容不一致单独告警,严格模式整包丢弃;
//   - 首片装不下上层协议头、拼起来超长,都要认出来;
//   - 总内存有上限,快满时从最占内存的来源那里挑最老的组驱逐,
//     灌垃圾分片的来源挤不掉正常设备的包;
//   - 重组超时按主机档案区分,截止时刻恰好到达的末片仍然算数
//     (截止时间点是含在内的:只有"晚于"截止才算超时)。
package reasm

import (
	"fmt"
	"sort"
	"time"
)

// FragOverhead 每个分片在网关侧的记账开销(字节)
const FragOverhead = 96

// 丢弃原因(机器可读,网页上另有中文说明)
const (
	RTimeout         = "timeout"
	REvicted         = "evicted-memory"
	ROversize        = "oversize"
	RFirstTooShort   = "first-fragment-too-short"
	ROverlapMismatch = "overlap-content-mismatch"
	RMalformed       = "malformed-fragment"
	RBeyondTotal     = "fragment-beyond-total"
	RConflictTotal   = "conflicting-total"
	RMemCap          = "memory-cap-exceeded"
)

// ReasonText 丢弃原因的中文说明
func ReasonText(r string) string {
	switch r {
	case RTimeout:
		return "重组超时,凑不齐被丢弃"
	case REvicted:
		return "内存紧张,被最占内存来源的淘汰规则驱逐"
	case ROversize:
		return "拼起来超过数据报最大长度"
	case RFirstTooShort:
		return "首部分片太短,装不下上层协议头"
	case ROverlapMismatch:
		return "重叠区内容不一致(严格模式整包丢弃)"
	case RMalformed:
		return "畸形分片:非末尾片长度不是 8 的倍数"
	case RBeyondTotal:
		return "分片超出了已知的数据报总长"
	case RConflictTotal:
		return "多个末尾分片给出的总长互相矛盾"
	case RMemCap:
		return "单个分片就超过内存上限,无法收留"
	}
	return r
}

// Key 一组分片的归属键
type Key struct {
	Version int    `json:"version"`
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	ID      uint32 `json:"id"`
	Proto   int    `json:"proto"`
}

func (k Key) String() string {
	return fmt.Sprintf("IPv%d %s→%s id=%d proto=%d", k.Version, k.Src, k.Dst, k.ID, k.Proto)
}

// Segment 拼好的包里一段连续字节的来源
type Segment struct {
	Start int `json:"start"`
	End   int `json:"end"`
	Frag  int `json:"frag"` // 赢得这一段的分片到达序号
}

// Frag 收到的一个分片
type Frag struct {
	Off  int
	Data []byte
	Seq  int // 到达序号
}

// Datagram 一组正在拼的分片
type Datagram struct {
	Key        Key
	Frags      []*Frag
	Mem        int // 记账内存
	Created    time.Time
	Deadline   time.Time
	HasFirst   bool
	TotalKnown bool
	Total      int
}

// coverage 已被覆盖的字节数(知道总长时按总长截断)
func (d *Datagram) coverage() int {
	n := 0
	for _, iv := range d.ranges() {
		n += iv[1] - iv[0]
	}
	return n
}

// ranges 已覆盖区间的并集(排序合并后)
func (d *Datagram) ranges() [][2]int {
	ivs := make([][2]int, 0, len(d.Frags))
	for _, f := range d.Frags {
		s, e := f.Off, f.Off+len(f.Data)
		if d.TotalKnown {
			if s > d.Total {
				continue
			}
			if e > d.Total {
				e = d.Total
			}
		}
		if s < e {
			ivs = append(ivs, [2]int{s, e})
		}
	}
	sort.Slice(ivs, func(i, j int) bool { return ivs[i][0] < ivs[j][0] })
	out := ivs[:0]
	for _, iv := range ivs {
		if len(out) > 0 && iv[0] <= out[len(out)-1][1] {
			if iv[1] > out[len(out)-1][1] {
				out[len(out)-1][1] = iv[1]
			}
		} else {
			out = append(out, iv)
		}
	}
	return out
}

func (d *Datagram) complete() bool {
	return d.HasFirst && d.TotalKnown && d.coverage() >= d.Total
}

// Event 一条网关日志
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // complete / drop / timeout / evict / alert
	Key    string    `json:"key"`
	Reason string    `json:"reason,omitempty"`
	Detail string    `json:"detail"`
}

// Alert 重叠内容不一致告警
type Alert struct {
	Time   time.Time `json:"time"`
	Key    string    `json:"key"`
	Detail string    `json:"detail"`
}

// CompletedRecord 一个拼好的包的档案(网页上展示"怎么拼起来的")
type CompletedRecord struct {
	Time     time.Time `json:"time"`
	Key      string    `json:"key"`
	Size     int       `json:"size"`
	Frags    int       `json:"frags"`
	Trace    []Segment `json:"trace"`
	Mismatch bool      `json:"mismatch"` // 拼的时候发现过重叠区内容不一致
}

// Outcome Add 的返回值;只是收进缓冲区时返回 nil
type Outcome struct {
	Key        Key
	Done       bool   // 拼好放行
	Dropped    bool   // 被丢弃
	Reason     string // 丢弃原因(见 R* 常量)
	Payload    []byte // 拼好的内容
	UpperProto int    // 真正的上层协议
	Trace      []Segment
}

// Engine 重组引擎。不是并发安全的,调用方自己加锁。
type Engine struct {
	MemCap     int
	MemUsed    int
	MemPeak    int
	PerSrc     map[string]int
	Dgrams     map[Key]*Datagram
	ProfileFor func(dst string) Profile

	Events    []Event
	Alerts    []Alert
	Completed []CompletedRecord

	Stats struct {
		Completed        int
		FragmentsIn      int
		FragmentsDropped int
		Dropped          map[string]int
		EvictedBySrc     map[string]int
	}

	seq int
}

func NewEngine(memCap int, profileFor func(dst string) Profile) *Engine {
	e := &Engine{
		MemCap:     memCap,
		PerSrc:     map[string]int{},
		Dgrams:     map[Key]*Datagram{},
		ProfileFor: profileFor,
	}
	e.Stats.Dropped = map[string]int{}
	e.Stats.EvictedBySrc = map[string]int{}
	return e
}

func (e *Engine) log(t time.Time, kind, key, reason, detail string) {
	e.Events = append(e.Events, Event{Time: t, Kind: kind, Key: key, Reason: reason, Detail: detail})
	if len(e.Events) > 300 {
		e.Events = e.Events[len(e.Events)-300:]
	}
}

func (e *Engine) alert(t time.Time, key, detail string) {
	e.Alerts = append(e.Alerts, Alert{Time: t, Key: key, Detail: detail})
	if len(e.Alerts) > 100 {
		e.Alerts = e.Alerts[len(e.Alerts)-100:]
	}
	e.log(t, "alert", key, "", detail)
}

// dropDgram 整组丢弃并回收内存
func (e *Engine) dropDgram(dg *Datagram, reason, detail string, now time.Time) {
	delete(e.Dgrams, dg.Key)
	e.MemUsed -= dg.Mem
	src := dg.Key.Src
	e.PerSrc[src] -= dg.Mem
	if e.PerSrc[src] <= 0 {
		delete(e.PerSrc, src)
	}
	e.Stats.Dropped[reason]++
	kind := "drop"
	if reason == RTimeout {
		kind = "timeout"
	} else if reason == REvicted {
		kind = "evict"
	}
	e.log(now, kind, dg.Key.String(), reason, detail)
}

func (e *Engine) removeDgram(dg *Datagram) {
	delete(e.Dgrams, dg.Key)
	e.MemUsed -= dg.Mem
	src := dg.Key.Src
	e.PerSrc[src] -= dg.Mem
	if e.PerSrc[src] <= 0 {
		delete(e.PerSrc, src)
	}
}

// evict 为 need 字节腾地方:每次找占用内存最多的来源,
// 驱逐它最老的一组。灌包来源永远是自己最占内存,所以先挤掉的是它自己。
func (e *Engine) evict(need int, now time.Time) bool {
	for e.MemUsed+need > e.MemCap {
		src, max := "", 0
		for s, m := range e.PerSrc {
			if m > max {
				max, src = m, s
			}
		}
		if max == 0 {
			return false
		}
		var victim *Datagram
		for _, d := range e.Dgrams {
			if d.Key.Src == src && (victim == nil || d.Created.Before(victim.Created)) {
				victim = d
			}
		}
		if victim == nil {
			return false
		}
		e.Stats.EvictedBySrc[src]++
		e.dropDgram(victim, REvicted,
			fmt.Sprintf("内存 %d/%d,来源 %s 占用最高(%d 字节),驱逐其最老的一组", e.MemUsed, e.MemCap, src, max), now)
	}
	return true
}

// Add 收进一个分片。now 由调用方给,方便测试和模拟。
func (e *Engine) Add(fi FragInfo, now time.Time) *Outcome {
	if !fi.IsFrag {
		return &Outcome{Done: true, Payload: fi.Payload, UpperProto: fi.UpperProto}
	}
	key := fi.Key()
	prof := e.ProfileFor(key.Dst)
	e.Stats.FragmentsIn++

	// 畸形检查:不是末尾片,载荷必须是 8 字节的倍数
	if fi.More && len(fi.Payload)%8 != 0 {
		e.Stats.FragmentsDropped++
		e.log(now, "drop", key.String(), RMalformed, "非末尾分片长度不是 8 的倍数")
		return &Outcome{Key: key, Dropped: true, Reason: RMalformed}
	}
	// 这一片自己就越过了最大长度
	if fi.Off+len(fi.Payload) > prof.MaxDatagram {
		e.Stats.FragmentsDropped++
		e.log(now, "drop", key.String(), ROversize,
			fmt.Sprintf("分片末端 %d 超过最大长度 %d", fi.Off+len(fi.Payload), prof.MaxDatagram))
		return &Outcome{Key: key, Dropped: true, Reason: ROversize}
	}

	dg := e.Dgrams[key]
	if dg != nil && now.After(dg.Deadline) {
		// 旧组已经超时(注意:恰好等于截止时刻不算超时,末片仍被接受)
		e.dropDgram(dg, RTimeout, "超过重组时限,旧组丢弃,晚到的分片另开新组", now)
		dg = nil
	}
	if dg == nil {
		dg = &Datagram{Key: key, Created: now, Deadline: now.Add(prof.Timeout)}
		e.Dgrams[key] = dg
	}

	need := len(fi.Payload) + FragOverhead
	if need > e.MemCap || !e.evict(need, now) {
		e.Stats.FragmentsDropped++
		e.log(now, "drop", key.String(), RMemCap,
			fmt.Sprintf("需要 %d 字节,上限 %d,腾不出来", need, e.MemCap))
		return &Outcome{Key: key, Dropped: true, Reason: RMemCap}
	}

	data := append([]byte(nil), fi.Payload...)
	e.seq++
	dg.Frags = append(dg.Frags, &Frag{Off: fi.Off, Data: data, Seq: e.seq})
	dg.Mem += need
	e.MemUsed += need
	e.PerSrc[key.Src] += need
	if e.MemUsed > e.MemPeak {
		e.MemPeak = e.MemUsed
	}

	if fi.Off == 0 {
		dg.HasFirst = true
	}
	if !fi.More {
		total := fi.Off + len(fi.Payload)
		if dg.TotalKnown && dg.Total != total {
			e.dropDgram(dg, RConflictTotal, "末尾分片给出的总长和之前记录的不一致", now)
			return &Outcome{Key: key, Dropped: true, Reason: RConflictTotal}
		}
		dg.TotalKnown = true
		dg.Total = total
		if total > prof.MaxDatagram {
			e.dropDgram(dg, ROversize, fmt.Sprintf("数据报总长 %d 超过上限 %d", total, prof.MaxDatagram), now)
			return &Outcome{Key: key, Dropped: true, Reason: ROversize}
		}
		// 总长定了,已有分片里不许有越界的
		for _, f := range dg.Frags {
			if f.Off+len(f.Data) > total {
				e.dropDgram(dg, RBeyondTotal, "有分片超出了末尾分片确定的总长", now)
				return &Outcome{Key: key, Dropped: true, Reason: RBeyondTotal}
			}
		}
	}
	if dg.TotalKnown && fi.Off+len(fi.Payload) > dg.Total {
		e.dropDgram(dg, RBeyondTotal, "分片超出了已知的数据报总长", now)
		return &Outcome{Key: key, Dropped: true, Reason: RBeyondTotal}
	}

	if dg.complete() {
		return e.finish(dg, prof, now)
	}
	return nil
}

// finish 拼包、检查、放行
func (e *Engine) finish(dg *Datagram, prof Profile, now time.Time) *Outcome {
	payload, trace, mismatches := assemble(dg.Frags, dg.Total, prof.Policy)

	// 首片检查:赢得字节 0 的那个分片,从 0 开始的连续长度要装得下上层协议头
	w0 := trace[0].Frag
	var f0 *Frag
	for _, f := range dg.Frags {
		if f.Seq == w0 {
			f0 = f
			break
		}
	}
	if len(f0.Data) < prof.MinFirstFrag {
		e.dropDgram(dg, RFirstTooShort,
			fmt.Sprintf("首部分片只有 %d 字节,装不下至少 %d 字节的上层协议头", len(f0.Data), prof.MinFirstFrag), now)
		return &Outcome{Key: dg.Key, Dropped: true, Reason: RFirstTooShort}
	}

	if len(mismatches) > 0 {
		e.alert(now, dg.Key.String(),
			fmt.Sprintf("重叠区内容不一致,首处偏移 %d(共发现至少 %d 处)", mismatches[0], len(mismatches)))
		if prof.Strict {
			e.dropDgram(dg, ROverlapMismatch, "严格模式:重叠区内容不一致,整包丢弃", now)
			return &Outcome{Key: dg.Key, Dropped: true, Reason: ROverlapMismatch}
		}
	}

	e.removeDgram(dg)
	e.Stats.Completed++
	rec := CompletedRecord{
		Time: now, Key: dg.Key.String(), Size: dg.Total,
		Frags: len(dg.Frags), Trace: trace, Mismatch: len(mismatches) > 0,
	}
	e.Completed = append(e.Completed, rec)
	if len(e.Completed) > 30 {
		e.Completed = e.Completed[len(e.Completed)-30:]
	}
	e.log(now, "complete", dg.Key.String(), "",
		fmt.Sprintf("拼好 %d 字节,%d 个分片,按「%s」取舍,放行", dg.Total, len(dg.Frags), prof.Policy))
	return &Outcome{Key: dg.Key, Done: true, Payload: payload, UpperProto: dg.Key.Proto, Trace: trace}
}

// Sweep 扫掉超时的组。now 恰好等于截止时刻不算超时。
func (e *Engine) Sweep(now time.Time) {
	for _, dg := range e.Dgrams {
		if now.After(dg.Deadline) {
			e.dropDgram(dg, RTimeout, "超过重组时限仍未凑齐", now)
		}
	}
}

// assemble 按主机系统的规矩拼包。
// 返回拼好的内容、逐段来源、以及重叠区内容不一致的位置(最多记 16 处)。
func assemble(frags []*Frag, total int, pol OverlapPolicy) ([]byte, []Segment, []int) {
	buf := make([]byte, total)
	owner := make([]int, total)
	for i := range owner {
		owner[i] = -1
	}
	order := make([]*Frag, len(frags))
	copy(order, frags)
	switch pol {
	case PolicyFirst: // 先到的占住就不让
		sort.SliceStable(order, func(i, j int) bool { return order[i].Seq < order[j].Seq })
		for _, f := range order {
			for i, b := range f.Data {
				if p := f.Off + i; p < total && owner[p] == -1 {
					owner[p] = f.Seq
					buf[p] = b
				}
			}
		}
	case PolicyLast: // 后到的直接盖掉
		sort.SliceStable(order, func(i, j int) bool { return order[i].Seq < order[j].Seq })
		for _, f := range order {
			for i, b := range f.Data {
				if p := f.Off + i; p < total {
					owner[p] = f.Seq
					buf[p] = b
				}
			}
		}
	case PolicyLowestOffset: // 偏移小的优先,一样偏移先到的优先
		sort.SliceStable(order, func(i, j int) bool {
			if order[i].Off != order[j].Off {
				return order[i].Off < order[j].Off
			}
			return order[i].Seq < order[j].Seq
		})
		for _, f := range order {
			for i, b := range f.Data {
				if p := f.Off + i; p < total && owner[p] == -1 {
					owner[p] = f.Seq
					buf[p] = b
				}
			}
		}
	}
	var trace []Segment
	for i := 0; i < total; {
		j := i + 1
		for j < total && owner[j] == owner[i] {
			j++
		}
		trace = append(trace, Segment{Start: i, End: j, Frag: owner[i]})
		i = j
	}
	// 重叠区内容比对:与取舍规则无关,只要两个分片盖住同一字节且内容不同就记
	seen := make([]bool, total)
	val := make([]byte, total)
	var mism []int
	for _, f := range frags {
		for i, b := range f.Data {
			p := f.Off + i
			if p >= total {
				continue
			}
			if seen[p] {
				if val[p] != b && len(mism) < 16 {
					mism = append(mism, p)
				}
			} else {
				seen[p] = true
				val[p] = b
			}
		}
	}
	return buf, trace, mism
}

// DgramView 网页上展示的一组正在拼的分片
type DgramView struct {
	Key        string   `json:"key"`
	Received   int      `json:"received"`
	Total      int      `json:"total"`
	TotalKnown bool     `json:"totalKnown"`
	Frags      int      `json:"frags"`
	Mem        int      `json:"mem"`
	AgeMs      int64    `json:"ageMs"`
	LeftMs     int64    `json:"leftMs"`
	Ranges     [][2]int `json:"ranges"`
}

// Views 当前所有在拼的组,按内存占用从大到小排
func (e *Engine) Views(now time.Time) []DgramView {
	out := make([]DgramView, 0, len(e.Dgrams))
	for _, dg := range e.Dgrams {
		out = append(out, DgramView{
			Key:        dg.Key.String(),
			Received:   dg.coverage(),
			Total:      dg.Total,
			TotalKnown: dg.TotalKnown,
			Frags:      len(dg.Frags),
			Mem:        dg.Mem,
			AgeMs:      now.Sub(dg.Created).Milliseconds(),
			LeftMs:     dg.Deadline.Sub(now).Milliseconds(),
			Ranges:     dg.ranges(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mem > out[j].Mem })
	return out
}
