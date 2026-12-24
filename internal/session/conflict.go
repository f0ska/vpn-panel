package session

import (
	"fmt"
	"slices"

	"vpn-panel/internal/tunnel"
)

// clearChecksToEnd is how many consecutive clear checks end a conflict. One is
// not enough: docs/vpn.sh releases its interface and port while it switches.
const clearChecksToEnd = 2

// conflict tracks whether another process holds a resource.
type conflict struct {
	present bool
	clear   int
	// problem is the last reported reason why the check itself failed.
	problem string
}

func (c *conflict) begin() (began bool) {
	began = !c.present
	c.present, c.clear = true, 0
	return began
}

func (c *conflict) observeClear() (ended bool) {
	if !c.present {
		return false
	}
	c.clear++
	if c.clear < clearChecksToEnd {
		return false
	}
	c.present, c.clear = false, 0
	return true
}

// observeConflicts is the periodic check of both resources.
func (s *Session) observeConflicts() {
	if s.closing {
		return
	}
	// The activation itself reports a conflict.
	if s.vpn.activation == nil {
		s.observeVPNConflict()
	}
	s.observeSOCKSConflict()
}

func (s *Session) observeVPNConflict() {
	foreign, err := s.wg.Conflicts()
	if !s.checkPossible(&s.vpnConflict, SourceWG, err) {
		return
	}
	if len(foreign) > 0 {
		s.beginVPNConflict(foreign)
	} else if s.vpnConflict.observeClear() {
		s.vpnConflicts = nil
		s.log(SourceWG, LevelInfo, "Інтерфейси іншого процесу опущено")
	}
}

func (s *Session) beginVPNConflict(foreign []Interface) {
	s.vpnConflict.begin()
	for _, name := range foreign {
		if !slices.Contains(s.vpnConflicts, name) {
			s.log(SourceWG, LevelWarn, fmt.Sprintf("Інтерфейс %s піднято іншим процесом", name))
		}
	}
	s.vpnConflicts = foreign
}

func (s *Session) observeSOCKSConflict() {
	check := s.tunnel.Conflict
	if s.socks.process != nil {
		check = s.socks.process.Conflict
	}
	foreign, err := check()
	if !s.checkPossible(&s.socksConflict, SourceSOCKS, err) {
		return
	}
	if foreign {
		s.beginSOCKSConflict()
	} else if s.socksConflict.observeClear() {
		s.log(SourceSOCKS, LevelInfo, fmt.Sprintf("Порт %d звільнено", tunnel.Port))
	}
}

func (s *Session) beginSOCKSConflict() {
	if s.socksConflict.begin() {
		s.log(SourceSOCKS, LevelWarn, fmt.Sprintf("Порт %d зайнятий іншим процесом", tunnel.Port))
	}
}

// checkPossible logs a changed reason why a conflict check failed.
func (s *Session) checkPossible(c *conflict, source Source, err error) bool {
	problem := ""
	if err != nil {
		problem = err.Error()
	}
	if problem != "" && problem != c.problem {
		s.log(source, LevelWarn, problem)
	}
	c.problem = problem
	return err == nil
}
