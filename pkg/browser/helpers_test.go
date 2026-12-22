package browser

import "github.com/projectdiscovery/rod/lib/proto"

func (b *Browser) pid() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.launcher == nil {
		return 0
	}
	return b.launcher.PID()
}

// openTabs counts the pages open in any browser context.
func (b *Browser) openTabs() int {
	res, err := (proto.TargetGetTargets{}).Call(b.engine)
	if err != nil {
		return -1
	}
	n := 0
	for _, target := range res.TargetInfos {
		if target.Type == proto.TargetTargetInfoTypePage {
			n++
		}
	}
	return n
}
