package reasm

// 参照实现:模拟"对端主机自己拼"的行为。
// 故意用和引擎完全不同的写法(逐字节、直来直去),
// 这样逐包对比才有意义——两边犯同一个错的概率才低。

// RefFrag 参照实现用的分片,下标即到达顺序
type RefFrag struct {
	Off  int
	Data []byte
	More bool
}

// RefOutcome 按主机系统自己的规矩判定一个数据报的最终命运。
// done 为真表示主机能拼出来,payload 是主机拼出的内容;
// 否则 reason 给出丢弃原因(空串表示根本凑不齐)。
func RefOutcome(frags []RefFrag, p Profile) (payload []byte, reason string, done bool) {
	total := -1
	for _, f := range frags {
		if !f.More {
			t := f.Off + len(f.Data)
			if total != -1 && total != t {
				return nil, RConflictTotal, false
			}
			total = t
		}
	}
	if total < 0 {
		return nil, "", false // 没有末尾片,凑不齐
	}
	if total > p.MaxDatagram {
		return nil, ROversize, false
	}
	// 覆盖检查 + 越界检查(逐字节)
	cov := make([]bool, total)
	have := 0
	for _, f := range frags {
		if f.Off+len(f.Data) > total {
			return nil, RBeyondTotal, false
		}
		for i := range f.Data {
			if !cov[f.Off+i] {
				cov[f.Off+i] = true
				have++
			}
		}
	}
	if have < total {
		return nil, "", false // 有洞,凑不齐
	}

	// 逐字节拼
	buf := make([]byte, total)
	switch p.Policy {
	case PolicyFirst:
		filled := make([]bool, total)
		for _, f := range frags {
			for i, b := range f.Data {
				if !filled[f.Off+i] {
					filled[f.Off+i] = true
					buf[f.Off+i] = b
				}
			}
		}
	case PolicyLast:
		for _, f := range frags {
			copy(buf[f.Off:], f.Data)
		}
	case PolicyLowestOffset:
		best := make([]int, total)
		for i := range best {
			best[i] = 1 << 30
		}
		for _, f := range frags {
			for i, b := range f.Data {
				if f.Off < best[f.Off+i] {
					best[f.Off+i] = f.Off
					buf[f.Off+i] = b
				}
			}
		}
	}

	// 首片检查:找到按该系统的规矩赢得字节 0 的分片,看它从 0 起带了多少字节
	w0len := 0
	switch p.Policy {
	case PolicyFirst, PolicyLowestOffset: // 偏移都是 0,先到的赢
		for _, f := range frags {
			if f.Off == 0 {
				w0len = len(f.Data)
				break
			}
		}
	case PolicyLast: // 最后到的偏移 0 分片赢
		for _, f := range frags {
			if f.Off == 0 {
				w0len = len(f.Data)
			}
		}
	}
	if w0len < p.MinFirstFrag {
		return nil, RFirstTooShort, false
	}

	// 重叠区内容不一致:严格模式整包丢
	if p.Strict && refOverlapMismatch(frags, total) {
		return nil, ROverlapMismatch, false
	}
	return buf, "", true
}

// refOverlapMismatch 独立写法的重叠内容比对(逐字节记账)
func refOverlapMismatch(frags []RefFrag, total int) bool {
	first := make(map[int]byte, total)
	for _, f := range frags {
		for i, b := range f.Data {
			p := f.Off + i
			if p >= total {
				continue
			}
			if v, ok := first[p]; ok {
				if v != b {
					return true
				}
			} else {
				first[p] = b
			}
		}
	}
	return false
}
