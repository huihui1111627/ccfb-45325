// 科考站窄带链路网关:分片重组 + 检查 + 模拟链路 + 网页监视。
//
// 程序里模拟:几台仪器(正常设备)、一台灌垃圾分片的 rogue 设备、
// 窄带链路(逐片延迟)、以及链路另一端的三台主机(Windows/Linux/BSD 规矩各不同)。
// 网关按"目的主机"的规矩拼包,拼好后放行给主机;
// 主机用自己系统的参照实现独立再拼一遍,逐字节核对网关的结果。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"gateway/reasm"
)

// ---------- 模拟的主机与设备 ----------

type host struct {
	name   string
	v4, v6 netip.Addr
	prof   reasm.Profile
}

type instrument struct {
	name   string
	v4, v6 netip.Addr
}

var hosts []host
var byDst map[string]reasm.Profile

func init() {
	profs := reasm.DefaultProfiles()
	hosts = []host{
		{"win-srv", netip.MustParseAddr("10.0.0.11"), netip.MustParseAddr("fd00::11"), profs["windows"]},
		{"linux-srv", netip.MustParseAddr("10.0.0.12"), netip.MustParseAddr("fd00::12"), profs["linux"]},
		{"bsd-srv", netip.MustParseAddr("10.0.0.13"), netip.MustParseAddr("fd00::13"), profs["bsd"]},
	}
	byDst = map[string]reasm.Profile{}
	for _, h := range hosts {
		byDst[h.v4.String()] = h.prof
		byDst[h.v6.String()] = h.prof
	}
}

var instruments = []instrument{
	{"cam-01 相机", netip.MustParseAddr("10.0.0.101"), netip.MustParseAddr("fd00::101")},
	{"seismo-02 地震仪", netip.MustParseAddr("10.0.0.102"), netip.MustParseAddr("fd00::102")},
	{"met-03 气象站", netip.MustParseAddr("10.0.0.103"), netip.MustParseAddr("fd00::103")},
}

var flooder = instrument{"rogue-99 不明设备", netip.MustParseAddr("10.0.0.199"), netip.MustParseAddr("fd00::199")}

// ---------- 网关 ----------

type pendingDatagram struct {
	frags []reasm.RefFrag
	host  host
	sent  time.Time
}

type gateway struct {
	mu  sync.Mutex
	eng *reasm.Engine

	pending map[uint32]pendingDatagram // 已发出、等网关放行的数据报

	// 主机侧逐字节核对的结果统计
	verifyOK       int
	verifyMismatch int
	verifyMissed   int // 网关没能放行(超时/被驱逐/丢弃)
	mismatchLog    []string
}

func newGateway() *gateway {
	g := &gateway{pending: map[uint32]pendingDatagram{}}
	g.eng = reasm.NewEngine(1<<20, func(dst string) reasm.Profile {
		if p, ok := byDst[dst]; ok {
			return p
		}
		return reasm.DefaultProfiles()["linux"]
	})
	return g
}

// handlePacket 网关收到线上一整个包(可能是一个分片)
func (g *gateway) handlePacket(raw []byte) {
	var fi reasm.FragInfo
	var err error
	if raw[0]>>4 == 6 {
		fi, err = reasm.ParseIPv6(raw)
	} else {
		fi, err = reasm.ParseIPv4(raw)
	}
	if err != nil {
		return
	}
	g.mu.Lock()
	out := g.eng.Add(fi, time.Now())
	g.mu.Unlock()
	if out != nil && out.Done {
		g.forward(out)
	}
}

// forward 放行拼好的包,主机用自己的规矩独立核对
func (g *gateway) forward(out *reasm.Outcome) {
	g.mu.Lock()
	pd, ok := g.pending[out.Key.ID]
	if ok {
		delete(g.pending, out.Key.ID)
	}
	g.mu.Unlock()
	if !ok {
		return // 灌包设备的分片,没登记过
	}
	// 主机按自己系统的规矩拼
	want, _, done := reasm.RefOutcome(pd.frags, pd.host.prof)
	g.mu.Lock()
	defer g.mu.Unlock()
	if !done {
		return
	}
	if string(want) == string(out.Payload) {
		g.verifyOK++
	} else {
		g.verifyMismatch++
		msg := fmt.Sprintf("%s id=%d 网关拼的和 %s(%s)自己拼的不一致!",
			time.Now().Format("15:04:05"), out.Key.ID, pd.host.name, pd.host.prof.Name)
		g.mismatchLog = append(g.mismatchLog, msg)
		if len(g.mismatchLog) > 20 {
			g.mismatchLog = g.mismatchLog[len(g.mismatchLog)-20:]
		}
	}
}

// ---------- 模拟流量 ----------

func splitPayload(rng *rand.Rand, payload []byte) []reasm.RefFrag {
	var frags []reasm.RefFrag
	for off := 0; off < len(payload); {
		remain := len(payload) - off
		n := 8 * (25 + rng.Intn(50)) // 200..600
		if n >= remain {
			n = remain
		}
		frags = append(frags, reasm.RefFrag{Off: off, Data: payload[off : off+n], More: off+n < len(payload)})
		off += n
	}
	return frags
}

var simID uint32 = 1000

// instrumentLoop 正常设备:隔一阵发一个数据报,偶尔制造重叠/重复
func instrumentLoop(g *gateway, inst instrument, rng *rand.Rand) {
	for {
		time.Sleep(time.Duration(400+rng.Intn(800)) * time.Millisecond)
		h := hosts[rng.Intn(len(hosts))]
		v6 := rng.Float64() < 0.5
		size := 300 + rng.Intn(1500)
		payload := make([]byte, size)
		rng.Read(payload)
		frags := splitPayload(rng, payload)
		// 15% 概率注入重叠(内容一致或冲突),10% 概率重复一片
		if r := rng.Float64(); r < 0.15 && len(frags) > 1 {
			v := rng.Intn(len(frags) - 1)
			if frags[v].Off >= 8 {
				start := frags[v].Off - 8
				end := frags[v].Off + len(frags[v].Data)
				data := append([]byte(nil), payload[start:end]...)
				if rng.Float64() < 0.5 {
					data[8+rng.Intn(len(data)-8)] ^= 0xff // 内容冲突
				}
				frags = append(frags, reasm.RefFrag{Off: start, Data: data, More: true})
			}
		} else if r < 0.25 && len(frags) > 1 {
			frags = append(frags, frags[rng.Intn(len(frags)-1)])
		}
		// 打乱到达顺序,末尾片(唯一 More=false)最后到
		var tail reasm.RefFrag
		rest := make([]reasm.RefFrag, 0, len(frags)-1)
		for _, f := range frags {
			if !f.More {
				tail = f
			} else {
				rest = append(rest, f)
			}
		}
		rng.Shuffle(len(rest), func(i, j int) { rest[i], rest[j] = rest[j], rest[i] })
		frags = append(rest, tail)

		g.mu.Lock()
		simID++
		id := simID
		g.pending[id] = pendingDatagram{frags: frags, host: h, sent: time.Now()}
		g.mu.Unlock()

		for _, f := range frags {
			var raw []byte
			if v6 {
				raw = reasm.BuildIPv6Packet(inst.v6, h.v6, id, 17, f.Off, f.More, f.Data, rng.Float64() < 0.5)
			} else {
				raw = reasm.BuildIPv4Packet(inst.v4, h.v4, uint16(id), 17, f.Off, f.More, f.Data)
			}
			time.Sleep(time.Duration(5+rng.Intn(20)) * time.Millisecond) // 窄带链路,逐片慢慢到
			g.handlePacket(raw)
		}
	}
}

// floodLoop 灌包设备:不停发只有开头没有结尾的大分片
func floodLoop(g *gateway) {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	junk := make([]byte, 1400)
	for {
		time.Sleep(15 * time.Millisecond)
		g.mu.Lock()
		simID++
		id := simID
		g.mu.Unlock()
		rng.Read(junk)
		raw := reasm.BuildIPv4Packet(flooder.v4, hosts[1].v4, uint16(id), 17, 0, true, junk)
		g.handlePacket(raw)
	}
}

// janitor 清理一直没被放行的登记(超时/被驱逐),并周期性 Sweep
func janitor(g *gateway) {
	for {
		time.Sleep(500 * time.Millisecond)
		now := time.Now()
		g.mu.Lock()
		g.eng.Sweep(now)
		for id, pd := range g.pending {
			if now.Sub(pd.sent) > 90*time.Second {
				delete(g.pending, id)
				g.verifyMissed++
			}
		}
		g.mu.Unlock()
	}
}

// ---------- 网页接口 ----------

type stateJSON struct {
	Now       string                  `json:"now"`
	MemUsed   int                     `json:"memUsed"`
	MemCap    int                     `json:"memCap"`
	MemPeak   int                     `json:"memPeak"`
	PerSrc    map[string]int          `json:"perSrc"`
	Dgrams    []reasm.DgramView       `json:"dgrams"`
	Events    []reasm.Event           `json:"events"`
	Alerts    []reasm.Alert           `json:"alerts"`
	Completed []reasm.CompletedRecord `json:"completed"`
	Stats     map[string]any          `json:"stats"`
	Verify    map[string]any          `json:"verify"`
}

func (g *gateway) state() stateJSON {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	s := stateJSON{
		Now:       now.Format("15:04:05"),
		MemUsed:   g.eng.MemUsed,
		MemCap:    g.eng.MemCap,
		MemPeak:   g.eng.MemPeak,
		PerSrc:    g.eng.PerSrc,
		Dgrams:    g.eng.Views(now),
		Completed: g.eng.Completed,
	}
	// 事件倒序(新的在前)
	for i := len(g.eng.Events) - 1; i >= 0 && len(s.Events) < 80; i-- {
		s.Events = append(s.Events, g.eng.Events[i])
	}
	for i := len(g.eng.Alerts) - 1; i >= 0 && len(s.Alerts) < 30; i-- {
		s.Alerts = append(s.Alerts, g.eng.Alerts[i])
	}
	s.Stats = map[string]any{
		"completed":    g.eng.Stats.Completed,
		"fragmentsIn":  g.eng.Stats.FragmentsIn,
		"fragsDropped": g.eng.Stats.FragmentsDropped,
		"dropped":      g.eng.Stats.Dropped,
		"evictedBySrc": g.eng.Stats.EvictedBySrc,
	}
	s.Verify = map[string]any{
		"ok": g.verifyOK, "mismatch": g.verifyMismatch, "missed": g.verifyMissed,
		"log": g.mismatchLog,
	}
	return s
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "网页监听地址")
	flag.Parse()

	g := newGateway()
	for _, inst := range instruments {
		rng := rand.New(rand.NewSource(time.Now().UnixNano() + int64(len(inst.name))))
		go instrumentLoop(g, inst, rng)
	}
	go floodLoop(g)
	go janitor(g)

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page)
	})
	http.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(g.state())
	})
	log.Printf("网关监视页: http://%s/", *addr)
	log.Fatal(http.ListenAndServe(*addr, nil))
}
