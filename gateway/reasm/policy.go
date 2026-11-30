package reasm

import "time"

// OverlapPolicy 两个分片盖住同一段字节时的取舍规则。
// 网关不能自作主张,必须照搬对端主机协议栈的老规矩,
// 否则网关检查的内容和主机真正拼出来的内容会不一样。
type OverlapPolicy int

const (
	PolicyFirst        OverlapPolicy = iota // 先到者优先 (Windows/Solaris 系)
	PolicyLast                              // 后到者优先 (Linux 系)
	PolicyLowestOffset                      // 偏移小者优先 (BSD 系)
)

func (p OverlapPolicy) String() string {
	switch p {
	case PolicyFirst:
		return "先到者优先"
	case PolicyLast:
		return "后到者优先"
	case PolicyLowestOffset:
		return "偏移小者优先"
	}
	return "未知"
}

// Profile 一类主机系统的重组行为档案
type Profile struct {
	Name         string        // 档案名
	Policy       OverlapPolicy // 重叠取舍规则
	Timeout      time.Duration // 重组超时,不同系统不一样
	MinFirstFrag int           // 首部分片至少要装下多少字节(上层协议头)
	MaxDatagram  int           // 拼起来的数据报最大长度
	Strict       bool          // 严格模式:重叠区内容不一致就整包丢掉
}

// DefaultProfiles 三种典型主机系统的默认档案
func DefaultProfiles() map[string]Profile {
	return map[string]Profile{
		"windows": {Name: "windows", Policy: PolicyFirst, Timeout: 60 * time.Second, MinFirstFrag: 8, MaxDatagram: 65535},
		"linux":   {Name: "linux", Policy: PolicyLast, Timeout: 30 * time.Second, MinFirstFrag: 8, MaxDatagram: 65535},
		"bsd":     {Name: "bsd", Policy: PolicyLowestOffset, Timeout: 15 * time.Second, MinFirstFrag: 8, MaxDatagram: 65535},
	}
}
