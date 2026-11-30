package reasm

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// FragInfo 从线上包里解析出来的分片信息(已换算成字节偏移)
type FragInfo struct {
	Version    int        // 4 或 6
	Src, Dst   netip.Addr // 源/目的地址
	ID         uint32     // 分片标识
	UpperProto int        // 真正的上层协议(IPv6 要穿过扩展头才能拿到)
	Off        int        // 载荷在数据报里的字节偏移
	More       bool       // 后面还有没有片
	Payload    []byte     // 这一片携带的数据
	IsFrag     bool       // 是不是分片(不是分片的包直接放行)
}

// Key 归组分片用的键
func (fi FragInfo) Key() Key {
	return Key{
		Version: fi.Version,
		Src:     fi.Src.String(),
		Dst:     fi.Dst.String(),
		ID:      fi.ID,
		Proto:   fi.UpperProto,
	}
}

var errShort = errors.New("包太短")

// ParseIPv4 解析 IPv4 包。模拟链路,不校验首部校验和。
func ParseIPv4(b []byte) (FragInfo, error) {
	var fi FragInfo
	if len(b) < 20 || b[0]>>4 != 4 {
		return fi, errShort
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return fi, errShort
	}
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total < ihl || total > len(b) {
		return fi, errShort
	}
	fo := binary.BigEndian.Uint16(b[6:8])
	fi.Version = 4
	fi.ID = uint32(binary.BigEndian.Uint16(b[4:6]))
	fi.Off = int(fo&0x1fff) * 8
	fi.More = fo&0x2000 != 0
	fi.UpperProto = int(b[9])
	fi.Src = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	fi.Dst = netip.AddrFrom4([4]byte{b[16], b[17], b[18], b[19]})
	fi.Payload = b[ihl:total]
	fi.IsFrag = fi.More || fi.Off > 0
	return fi, nil
}

// IPv6 扩展头类型
const (
	extHopByHop = 0
	extRouting  = 43
	extFragment = 44
	extDestOpts = 60
)

// ParseIPv6 解析 IPv6 包。扩展头链里可能夹着分片头,
// 要一路走过分片头才能知道真正的上层协议。
func ParseIPv6(b []byte) (FragInfo, error) {
	var fi FragInfo
	if len(b) < 40 || b[0]>>4 != 6 {
		return fi, errShort
	}
	plen := int(binary.BigEndian.Uint16(b[4:6]))
	end := 40 + plen
	if end > len(b) {
		return fi, errShort
	}
	fi.Version = 6
	fi.Src = netip.AddrFrom16([16]byte(b[8:24]))
	fi.Dst = netip.AddrFrom16([16]byte(b[24:40]))
	nh := int(b[6])
	off := 40
	for {
		switch nh {
		case extHopByHop, extRouting, extDestOpts:
			if off+2 > end {
				return fi, errShort
			}
			hl := (int(b[off+1]) + 1) * 8
			nh = int(b[off])
			off += hl
			if off > end {
				return fi, errShort
			}
		case extFragment:
			if off+8 > end {
				return fi, errShort
			}
			foff := binary.BigEndian.Uint16(b[off+2 : off+4])
			fi.UpperProto = int(b[off]) // 分片头里记的才是真正的上层协议
			fi.Off = int(foff>>3) * 8
			fi.More = foff&1 != 0
			fi.ID = binary.BigEndian.Uint32(b[off+4 : off+8])
			fi.Payload = b[off+8 : end]
			fi.IsFrag = true
			return fi, nil
		default:
			// 没有分片头,nh 就是上层协议
			fi.UpperProto = nh
			fi.Payload = b[off:end]
			fi.IsFrag = false
			return fi, nil
		}
	}
}

// BuildIPv4Packet 造一个 IPv4 分片包(模拟链路用)
func BuildIPv4Packet(src, dst netip.Addr, id uint16, proto, offBytes int, more bool, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	binary.BigEndian.PutUint16(b[4:6], id)
	fo := uint16(offBytes/8) & 0x1fff
	if more {
		fo |= 0x2000
	}
	binary.BigEndian.PutUint16(b[6:8], fo)
	b[8] = 64
	b[9] = byte(proto)
	s4, d4 := src.As4(), dst.As4()
	copy(b[12:16], s4[:])
	copy(b[16:20], d4[:])
	copy(b[20:], payload)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	return b
}

// BuildIPv6Packet 造一个 IPv6 分片包。hopByHop 为真时在分片头前面
// 再夹一个逐跳选项扩展头,模拟"扩展头里夹着分片头"的情形。
func BuildIPv6Packet(src, dst netip.Addr, id uint32, upper, offBytes int, more bool, payload []byte, hopByHop bool) []byte {
	var pre []byte
	if hopByHop {
		// 8 字节逐跳选项头: 下一头=44(分片), 长度 0, 其余填充
		pre = []byte{extFragment, 0, 0, 0, 0, 0, 0, 0}
	}
	frag := make([]byte, 8)
	frag[0] = byte(upper)
	fo := uint16(offBytes/8) << 3
	if more {
		fo |= 1
	}
	binary.BigEndian.PutUint16(frag[2:4], fo)
	binary.BigEndian.PutUint32(frag[4:8], id)
	plen := len(pre) + 8 + len(payload)
	b := make([]byte, 40, 40+plen)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(plen))
	if hopByHop {
		b[6] = extHopByHop
	} else {
		b[6] = extFragment
	}
	b[7] = 64
	s16, d16 := src.As16(), dst.As16()
	copy(b[8:24], s16[:])
	copy(b[24:40], d16[:])
	b = append(b, pre...)
	b = append(b, frag...)
	return append(b, payload...)
}
