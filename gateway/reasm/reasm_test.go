package reasm

import (
	"bytes"
	"fmt"
	"math/rand"
	"net/netip"
	"testing"
	"time"
)

// ---------- 分片生成器(固定种子) ----------

// splitPayload 把载荷切成合法分片:偏移 8 字节对齐,非末尾片长度是 8 的倍数
func splitPayload(rng *rand.Rand, payload []byte) []RefFrag {
	var frags []RefFrag
	for off := 0; off < len(payload); {
		remain := len(payload) - off
		n := 8 * (1 + rng.Intn(80)) // 8..640
		if n >= remain {
			n = remain
		}
		frags = append(frags, RefFrag{Off: off, Data: payload[off : off+n], More: off+n < len(payload)})
		off += n
	}
	return frags
}

// genDatagram 生成一个数据报的全部分片(按到达顺序排好)。
// 随机混入:重叠(内容一致或冲突)、重复、截断。
// 保证:完成(如果会发生)只会在最后一片到达时发生,便于逐包对照。
func genDatagram(rng *rand.Rand) (payload []byte, frags []RefFrag, truncated bool) {
	size := 40 + rng.Intn(4000)
	payload = make([]byte, size)
	rng.Read(payload)
	frags = splitPayload(rng, payload)
	if len(frags) < 2 {
		return payload, frags, false
	}
	lastIdx := len(frags) - 1 // 末尾片的位置(More=false 的只有它)
	switch r := rng.Float64(); {
	case r < 0.25:
		// 重叠:挑一个非末尾片,往前挪 8 字节再发一份
		v := rng.Intn(len(frags) - 1)
		if frags[v].Off >= 8 {
			start := frags[v].Off - 8
			end := frags[v].Off + len(frags[v].Data)
			data := append([]byte(nil), payload[start:end]...)
			if rng.Float64() < 0.5 {
				// 内容冲突:只改与 victim 重叠的区域(data[8:])
				for i, n := 0, 1+rng.Intn(4); i < n; i++ {
					data[8+rng.Intn(len(data)-8)] ^= 0xff
				}
			}
			frags = append(frags, RefFrag{Off: start, Data: data, More: true})
		}
	case r < 0.40:
		// 重复:某个非末尾片原样再来一份
		frags = append(frags, frags[rng.Intn(len(frags)-1)])
	case r < 0.50:
		// 截断:尾部若干片永远不到(模拟只有开头没有结尾的残包)
		cut := 1 + rng.Intn(len(frags)-1)
		return payload, frags[:len(frags)-cut], true
	}
	// 打乱到达顺序,但末尾片(唯一 More=false)固定最后到,
	// 这样引擎不会在收齐之前就提前完成,对照才有意义
	tail := frags[lastIdx]
	head := make([]RefFrag, 0, len(frags)-1)
	head = append(head, frags[:lastIdx]...)
	head = append(head, frags[lastIdx+1:]...)
	rng.Shuffle(len(head), func(i, j int) { head[i], head[j] = head[j], head[i] })
	return payload, append(head, tail), false
}

// ---------- 主对照测试:每种主机系统逐包对比 ----------

func TestFuzzAgainstReference(t *testing.T) {
	rng := rand.New(rand.NewSource(20240501))
	base := DefaultProfiles()
	profs := []Profile{base["windows"], base["linux"], base["bsd"]}
	for _, p := range []Profile{base["windows"], base["linux"], base["bsd"]} {
		p.Strict = true
		p.Name += "-strict"
		profs = append(profs, p)
	}
	byDst := map[string]Profile{}
	for i, p := range profs {
		byDst[fmt.Sprintf("10.0.0.%d", i+1)] = p
	}
	eng := NewEngine(16<<20, func(dst string) Profile { return byDst[dst] })

	const N = 20000
	var completed, dropped, truncatedN, timeoutN int
	clock := time.Unix(1_700_000_000, 0)
	for i := 0; i < N; i++ {
		pi := rng.Intn(len(profs))
		prof := profs[pi]
		dst := fmt.Sprintf("10.0.0.%d", pi+1)
		_, frags, trunc := genDatagram(rng)
		want, wantReason, wantDone := RefOutcome(frags, prof)

		clock = clock.Add(time.Second)
		src := netip.MustParseAddr(fmt.Sprintf("10.1.%d.7", i%5))
		dstA := netip.MustParseAddr(dst)
		var final *Outcome
		for j, f := range frags {
			fi := FragInfo{
				Version: 4, Src: src, Dst: dstA, ID: uint32(i + 1),
				UpperProto: 17, Off: f.Off, More: f.More, Payload: f.Data, IsFrag: true,
			}
			if out := eng.Add(fi, clock.Add(time.Duration(j)*time.Millisecond)); out != nil {
				final = out
			}
		}
		eng.Sweep(clock.Add(500 * time.Millisecond))

		switch {
		case trunc:
			truncatedN++
			if final != nil && final.Done {
				t.Fatalf("#%d 截断的数据报竟被拼出来了", i)
			}
		case wantDone:
			if final == nil || !final.Done {
				t.Fatalf("#%d 主机(%s)能拼出来,网关却放不出来", i, prof.Name)
			}
			if !bytes.Equal(final.Payload, want) {
				t.Fatalf("#%d 主机(%s)拼的和网关拼的不一致", i, prof.Name)
			}
			completed++
		default:
			if final != nil && final.Done {
				t.Fatalf("#%d 主机(%s)要丢(%s),网关却放行了", i, prof.Name, wantReason)
			}
			if final == nil || final.Reason != wantReason {
				t.Fatalf("#%d 丢弃原因不一致: 网关=%v 主机=%s", i, final, wantReason)
			}
			dropped++
		}
	}
	eng.Sweep(clock.Add(2 * time.Hour))
	timeoutN = eng.Stats.Dropped[RTimeout]

	if eng.MemUsed != 0 {
		t.Fatalf("全部结束后内存没回收干净: 剩 %d 字节", eng.MemUsed)
	}
	if eng.MemPeak > eng.MemCap {
		t.Fatalf("内存峰值 %d 超过上限 %d", eng.MemPeak, eng.MemCap)
	}
	if timeoutN != truncatedN {
		t.Fatalf("超时数 %d 和截断数 %d 对不上", timeoutN, truncatedN)
	}
	if len(eng.Alerts) == 0 {
		t.Fatal("混入了内容冲突的重叠分片,却一次告警都没有")
	}
	t.Logf("完成=%d 按规矩丢弃=%d 截断超时=%d 告警(近100条窗口)=%d 内存峰值=%d/%d",
		completed, dropped, timeoutN, len(eng.Alerts), eng.MemPeak, eng.MemCap)
}

// ---------- 内存上限与公平性:灌包来源挤不掉正常设备 ----------

func TestMemoryFloodFairness(t *testing.T) {
	prof := DefaultProfiles()["linux"]
	eng := NewEngine(64*1024, func(string) Profile { return prof })
	rng := rand.New(rand.NewSource(99))
	const flood = "10.9.9.9"
	legits := []string{"10.1.1.1", "10.1.1.2", "10.1.1.3"}
	clock := time.Unix(1_700_000_000, 0)
	fid := uint32(1)
	mk := func(src string, id uint32, off int, more bool, n int) FragInfo {
		return FragInfo{
			Version: 4, Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr("10.0.0.1"),
			ID: id, UpperProto: 17, Off: off, More: more,
			Payload: make([]byte, n), IsFrag: true,
		}
	}
	type job struct {
		src  string
		id   uint32
		next int
		size int
	}
	var jobs []job
	totalLegit, doneLegit := 0, 0
	for round := 0; round < 4000; round++ {
		clock = clock.Add(2 * time.Millisecond)
		// 灌包:每轮 3 个只有开头没有结尾的大分片
		for k := 0; k < 3; k++ {
			eng.Add(mk(flood, fid, 0, true, 1400), clock)
			fid++
		}
		// 正常设备:每 10 轮发起一个 1200 字节的数据报(两片)
		if round%10 == 0 {
			j := job{src: legits[rng.Intn(len(legits))], id: fid, size: 1200}
			fid++
			jobs = append(jobs, j)
			totalLegit++
		}
		keep := jobs[:0]
		for _, j := range jobs {
			off := j.next * 600
			n := 600
			if off+n > j.size {
				n = j.size - off
			}
			out := eng.Add(mk(j.src, j.id, off, off+n < j.size, n), clock)
			j.next++
			if out != nil && out.Done {
				doneLegit++
			}
			if j.next*600 < j.size && (out == nil || !out.Done) {
				keep = append(keep, j)
			}
		}
		jobs = keep
		eng.Sweep(clock)
	}
	if eng.MemPeak > eng.MemCap {
		t.Fatalf("内存峰值 %d 超过上限 %d", eng.MemPeak, eng.MemCap)
	}
	rate := float64(doneLegit) / float64(totalLegit)
	if rate < 0.95 {
		t.Fatalf("正常设备完成率 %.2f%% 太低,被灌包来源挤掉了", rate*100)
	}
	if eng.Stats.EvictedBySrc[flood] == 0 {
		t.Fatal("灌包来源一次都没被驱逐,不公平")
	}
	legitEvicted := 0
	for s, n := range eng.Stats.EvictedBySrc {
		if s != flood {
			legitEvicted += n
		}
	}
	t.Logf("正常设备完成率 %.2f%% (%d/%d),驱逐: 灌包来源=%d 正常设备=%d,内存峰值=%d/%d",
		rate*100, doneLegit, totalLegit, eng.Stats.EvictedBySrc[flood], legitEvicted, eng.MemPeak, eng.MemCap)
}

// ---------- 超时边界:截止那一刻恰好赶到的末片 ----------

func TestTimeoutBoundary(t *testing.T) {
	prof := Profile{Name: "t", Policy: PolicyFirst, Timeout: 30 * time.Second, MinFirstFrag: 8, MaxDatagram: 65535}
	eng := NewEngine(1<<20, func(string) Profile { return prof })
	t0 := time.Unix(1_000_000, 0)
	src := netip.MustParseAddr("10.2.2.2")
	dst := netip.MustParseAddr("10.0.0.1")
	mk := func(id uint32, off int, more bool, n int) FragInfo {
		return FragInfo{Version: 4, Src: src, Dst: dst, ID: id, UpperProto: 17,
			Off: off, More: more, Payload: make([]byte, n), IsFrag: true}
	}

	// 情形 1:末片恰好踩在截止时刻到达 → 必须接受并拼出来
	eng.Add(mk(1, 0, true, 64), t0)
	out := eng.Add(mk(1, 64, false, 32), t0.Add(30*time.Second))
	if out == nil || !out.Done {
		t.Fatal("截止时刻恰好到达的末片应当被接受")
	}

	// 情形 2:晚截止时刻 1ns 到达 → 旧组超时丢弃,这片另开新组(凑不齐)
	eng.Add(mk(2, 0, true, 64), t0)
	out = eng.Add(mk(2, 64, false, 32), t0.Add(30*time.Second+1))
	if out != nil && out.Done {
		t.Fatal("超过截止时刻到达,不应当完成")
	}
	if eng.Stats.Dropped[RTimeout] != 1 {
		t.Fatalf("应当记一次超时,实际 %d", eng.Stats.Dropped[RTimeout])
	}
	if len(eng.Dgrams) != 1 {
		t.Fatalf("晚到的末片应当另开一个新组,当前组数 %d", len(eng.Dgrams))
	}

	// 情形 3:Sweep 在截止时刻不扫,过了才扫
	eng.Add(mk(3, 0, true, 64), t0)
	eng.Sweep(t0.Add(30 * time.Second))
	if len(eng.Dgrams) != 2 {
		t.Fatal("截止时刻 Sweep 不应扫掉")
	}
	eng.Sweep(t0.Add(30*time.Second + 1))
	if len(eng.Dgrams) != 1 {
		t.Fatal("过了截止时刻 Sweep 应当扫掉")
	}
}

// ---------- 三种取舍规矩的小样例(手算答案) ----------

func TestOverlapPolicies(t *testing.T) {
	A := RefFrag{Off: 0, Data: bytes.Repeat([]byte{'A'}, 16), More: true}
	B := RefFrag{Off: 8, Data: bytes.Repeat([]byte{'B'}, 8), More: false}
	allA := bytes.Repeat([]byte{'A'}, 16)
	aThenB := append([]byte{'A'}, bytes.Repeat([]byte{'B'}, 8)...) // 占位,下面直接构造
	_ = aThenB
	mixed := append(bytes.Repeat([]byte{'A'}, 8), bytes.Repeat([]byte{'B'}, 8)...)
	cases := []struct {
		name  string
		pol   OverlapPolicy
		frags []RefFrag
		want  []byte
	}{
		{"先到优先-A先", PolicyFirst, []RefFrag{A, B}, allA},
		{"先到优先-B先", PolicyFirst, []RefFrag{B, A}, mixed},
		{"后到优先-A先", PolicyLast, []RefFrag{A, B}, mixed},
		{"后到优先-B先", PolicyLast, []RefFrag{B, A}, allA},
		{"偏移优先-A先", PolicyLowestOffset, []RefFrag{A, B}, allA},
		{"偏移优先-B先", PolicyLowestOffset, []RefFrag{B, A}, allA},
	}
	for _, c := range cases {
		prof := Profile{Name: c.name, Policy: c.pol, Timeout: time.Minute, MinFirstFrag: 8, MaxDatagram: 65535}
		got, reason, done := RefOutcome(c.frags, prof)
		if !done || !bytes.Equal(got, c.want) {
			t.Fatalf("%s 参照实现: done=%v reason=%s", c.name, done, reason)
		}
		eng := NewEngine(1<<20, func(string) Profile { return prof })
		now := time.Unix(1_000_000, 0)
		var out *Outcome
		for i, f := range c.frags {
			out = eng.Add(FragInfo{
				Version: 4, Src: netip.MustParseAddr("10.3.3.3"), Dst: netip.MustParseAddr("10.0.0.1"),
				ID: 1, UpperProto: 17, Off: f.Off, More: f.More, Payload: f.Data, IsFrag: true,
			}, now.Add(time.Duration(i)*time.Millisecond))
		}
		if out == nil || !out.Done || !bytes.Equal(out.Payload, c.want) {
			t.Fatalf("%s 引擎结果和规矩不符", c.name)
		}
	}
}

// ---------- 首片太短 / 超长 / 严格模式 ----------

func TestFirstFragmentTooShort(t *testing.T) {
	prof := Profile{Name: "t", Policy: PolicyFirst, Timeout: time.Minute, MinFirstFrag: 16, MaxDatagram: 65535}
	eng := NewEngine(1<<20, func(string) Profile { return prof })
	now := time.Unix(1_000_000, 0)
	src, dst := netip.MustParseAddr("10.4.4.4"), netip.MustParseAddr("10.0.0.1")
	// 首片只有 8 字节,装不下 16 字节的上层头
	eng.Add(FragInfo{Version: 4, Src: src, Dst: dst, ID: 1, UpperProto: 6, Off: 0, More: true, Payload: make([]byte, 8), IsFrag: true}, now)
	out := eng.Add(FragInfo{Version: 4, Src: src, Dst: dst, ID: 1, UpperProto: 6, Off: 8, More: false, Payload: make([]byte, 16), IsFrag: true}, now)
	if out == nil || !out.Dropped || out.Reason != RFirstTooShort {
		t.Fatalf("首片太短没认出来: %+v", out)
	}
}

func TestOversize(t *testing.T) {
	prof := Profile{Name: "t", Policy: PolicyFirst, Timeout: time.Minute, MinFirstFrag: 8, MaxDatagram: 65535}
	eng := NewEngine(1<<20, func(string) Profile { return prof })
	now := time.Unix(1_000_000, 0)
	src, dst := netip.MustParseAddr("10.5.5.5"), netip.MustParseAddr("10.0.0.1")
	eng.Add(FragInfo{Version: 4, Src: src, Dst: dst, ID: 1, UpperProto: 17, Off: 0, More: true, Payload: make([]byte, 1000), IsFrag: true}, now)
	// 末尾片把总长顶到 66000 > 65535
	out := eng.Add(FragInfo{Version: 4, Src: src, Dst: dst, ID: 1, UpperProto: 17, Off: 65000, More: false, Payload: make([]byte, 1000), IsFrag: true}, now)
	if out == nil || !out.Dropped || out.Reason != ROversize {
		t.Fatalf("超长没认出来: %+v", out)
	}
}

func TestStrictModeDropsMismatch(t *testing.T) {
	mk := func(strict bool) Profile {
		return Profile{Name: "t", Policy: PolicyFirst, Timeout: time.Minute, MinFirstFrag: 8, MaxDatagram: 65535, Strict: strict}
	}
	src, dst := netip.MustParseAddr("10.6.6.6"), netip.MustParseAddr("10.0.0.1")
	frags := []RefFrag{
		{Off: 0, Data: bytes.Repeat([]byte{'A'}, 16), More: true},
		{Off: 8, Data: bytes.Repeat([]byte{'B'}, 8), More: false}, // 重叠且内容冲突
	}
	// 非严格:放行 + 告警
	eng := NewEngine(1<<20, func(string) Profile { return mk(false) })
	now := time.Unix(1_000_000, 0)
	var out *Outcome
	for i, f := range frags {
		out = eng.Add(FragInfo{Version: 4, Src: src, Dst: dst, ID: 1, UpperProto: 17, Off: f.Off, More: f.More, Payload: f.Data, IsFrag: true}, now.Add(time.Duration(i)*time.Millisecond))
	}
	if out == nil || !out.Done {
		t.Fatal("非严格模式应当放行")
	}
	if len(eng.Alerts) != 1 {
		t.Fatal("内容不一致应当告警")
	}
	// 严格:整包丢
	eng2 := NewEngine(1<<20, func(string) Profile { return mk(true) })
	for i, f := range frags {
		out = eng2.Add(FragInfo{Version: 4, Src: src, Dst: dst, ID: 1, UpperProto: 17, Off: f.Off, More: f.More, Payload: f.Data, IsFrag: true}, now.Add(time.Duration(i)*time.Millisecond))
	}
	if out == nil || !out.Dropped || out.Reason != ROverlapMismatch {
		t.Fatalf("严格模式应当整包丢弃: %+v", out)
	}
}

// ---------- 报文解析:IPv4 / IPv6(扩展头里夹分片头) ----------

func TestParseIPv4(t *testing.T) {
	src := netip.MustParseAddr("10.0.0.5")
	dst := netip.MustParseAddr("10.0.0.9")
	payload := bytes.Repeat([]byte{0xab}, 64)
	raw := BuildIPv4Packet(src, dst, 0x1234, 17, 128, true, payload)
	fi, err := ParseIPv4(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsFrag || fi.Off != 128 || !fi.More || fi.ID != 0x1234 || fi.UpperProto != 17 ||
		fi.Src != src || fi.Dst != dst || !bytes.Equal(fi.Payload, payload) {
		t.Fatalf("IPv4 解析不对: %+v", fi)
	}
	// 非分片包
	raw = BuildIPv4Packet(src, dst, 1, 6, 0, false, payload)
	fi, err = ParseIPv4(raw)
	if err != nil || fi.IsFrag {
		t.Fatalf("非分片包误判: %+v err=%v", fi, err)
	}
}

func TestParseIPv6WithExtHeaders(t *testing.T) {
	src := netip.MustParseAddr("fd00::5")
	dst := netip.MustParseAddr("fd00::9")
	payload := bytes.Repeat([]byte{0xcd}, 48)
	// 逐跳选项头 + 分片头:分片头夹在扩展头链里
	raw := BuildIPv6Packet(src, dst, 0xdeadbeef, 58, 256, true, payload, true)
	fi, err := ParseIPv6(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsFrag || fi.Off != 256 || !fi.More || fi.ID != 0xdeadbeef {
		t.Fatalf("IPv6 分片头解析不对: %+v", fi)
	}
	if fi.UpperProto != 58 {
		t.Fatalf("穿过扩展头找到的上层协议不对: %d,应为 58(ICMPv6)", fi.UpperProto)
	}
	if !bytes.Equal(fi.Payload, payload) {
		t.Fatal("IPv6 载荷不对")
	}
	// 不带逐跳头也要对
	raw = BuildIPv6Packet(src, dst, 7, 17, 0, false, payload, false)
	fi, err = ParseIPv6(raw)
	if err != nil || fi.UpperProto != 17 || fi.More {
		t.Fatalf("IPv6 无扩展头解析不对: %+v err=%v", fi, err)
	}
}

// ---------- IPv4/IPv6 双栈端到端:线上包 → 解析 → 重组 → 对照 ----------

func TestWireEndToEnd(t *testing.T) {
	rng := rand.New(rand.NewSource(4242))
	profs := DefaultProfiles()
	names := []string{"windows", "linux", "bsd"}
	byDst := map[string]Profile{}
	for i, n := range names {
		byDst[fmt.Sprintf("10.0.0.%d", 10+i)] = profs[n]
		byDst[fmt.Sprintf("fd00::%x", 10+i)] = profs[n]
	}
	eng := NewEngine(4<<20, func(dst string) Profile { return byDst[dst] })
	clock := time.Unix(1_700_000_000, 0)
	for i := 0; i < 3000; i++ {
		prof := profs[names[rng.Intn(3)]]
		v6 := rng.Float64() < 0.5
		size := 64 + rng.Intn(2000)
		payload := make([]byte, size)
		rng.Read(payload)
		frags := splitPayload(rng, payload)
		want, _, wantDone := RefOutcome(frags, prof)
		if !wantDone {
			t.Fatal("正常分片参照实现应当能拼出来")
		}
		clock = clock.Add(time.Second)
		var out *Outcome
		for j, f := range frags {
			var raw []byte
			if v6 {
				src := netip.MustParseAddr("fd00::99")
				dst := netip.MustParseAddr(fmt.Sprintf("fd00::%x", 10+rng.Intn(3)))
				_ = dst
				dst = netip.MustParseAddr(fmt.Sprintf("fd00::%x", 10+indexOf(names, prof.Name)))
				raw = BuildIPv6Packet(src, dst, uint32(i+1), 17, f.Off, f.More, f.Data, rng.Float64() < 0.5)
			} else {
				src := netip.MustParseAddr("10.9.9.9")
				dst := netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", 10+indexOf(names, prof.Name)))
				raw = BuildIPv4Packet(src, dst, uint16(i+1), 17, f.Off, f.More, f.Data)
			}
			var fi FragInfo
			var err error
			if raw[0]>>4 == 6 {
				fi, err = ParseIPv6(raw)
			} else {
				fi, err = ParseIPv4(raw)
			}
			if err != nil {
				t.Fatal(err)
			}
			if o := eng.Add(fi, clock.Add(time.Duration(j)*time.Millisecond)); o != nil {
				out = o
			}
		}
		if out == nil || !out.Done {
			t.Fatalf("#%d 线上包没能拼出来", i)
		}
		if !bytes.Equal(out.Payload, want) {
			t.Fatalf("#%d 线上包拼出来和参照不一致", i)
		}
		if out.UpperProto != 17 {
			t.Fatalf("#%d 上层协议应为 17,得到 %d", i, out.UpperProto)
		}
	}
}

func indexOf(ss []string, s string) int {
	for i, x := range ss {
		if x == s {
			return i
		}
	}
	return 0
}
