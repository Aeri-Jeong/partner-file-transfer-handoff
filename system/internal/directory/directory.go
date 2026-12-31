// Package directory 는 사용자·협력사 명부다. 운영에서는 인사·SSO 연동으로 채운다.
package directory

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"time"
)

type Partner struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	RBSCIDRs    []string `json:"rbs_cidrs"`    // 지정 장소(RBS) IP 대역
	ContractEnd string   `json:"contract_end"` // YYYY-MM-DD
	nets        []netip.Prefix
}

type User struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Type     string   `json:"type"` // employee | partner
	Partner  string   `json:"partner,omitempty"`
	Roles    []string `json:"roles,omitempty"` // sysadmin | auditor
	Disabled bool     `json:"disabled,omitempty"`
}

type Directory struct {
	InternalCIDRs []string  `json:"internal_cidrs"` // 사내망 대역
	Partners      []Partner `json:"partners"`
	Users         []User    `json:"users"`

	internal []netip.Prefix
	users    map[string]User
	partners map[string]*Partner
}

func Load(path string) (*Directory, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse 는 명부를 읽고 정책 위반이 있으면 거부한다.
func Parse(b []byte) (*Directory, error) {
	d := &Directory{users: map[string]User{}, partners: map[string]*Partner{}}
	if err := json.Unmarshal(b, d); err != nil {
		return nil, err
	}
	var err error
	if d.internal, err = prefixes(d.InternalCIDRs); err != nil {
		return nil, err
	}
	for i := range d.Partners {
		p := &d.Partners[i]
		if p.nets, err = prefixes(p.RBSCIDRs); err != nil {
			return nil, err
		}
		if _, err := time.Parse("2006-01-02", p.ContractEnd); err != nil {
			return nil, fmt.Errorf("협력사 %s: 계약 종료일 형식 오류", p.ID)
		}
		d.partners[p.ID] = p
	}
	for _, u := range d.Users {
		switch u.Type {
		case "employee":
			if u.Partner != "" {
				return nil, fmt.Errorf("%s: 임직원에게 협력사 소속을 줄 수 없음", u.ID)
			}
			// 직무 분리: 시스템관리와 보안감사는 같은 사람에게 주지 않는다.
			if slices.Contains(u.Roles, "sysadmin") && slices.Contains(u.Roles, "auditor") {
				return nil, fmt.Errorf("%s: 시스템관리와 보안감사 겸직 불가", u.ID)
			}
			for _, r := range u.Roles {
				if r != "sysadmin" && r != "auditor" {
					return nil, fmt.Errorf("%s: 알 수 없는 관리 권한 %q", u.ID, r)
				}
			}
		case "partner":
			if _, ok := d.partners[u.Partner]; !ok {
				return nil, fmt.Errorf("%s: 등록되지 않은 협력사 %q", u.ID, u.Partner)
			}
			if len(u.Roles) > 0 {
				return nil, fmt.Errorf("%s: 관리 권한은 임직원에게만 줄 수 있음", u.ID)
			}
		default:
			return nil, fmt.Errorf("%s: 사용자 유형은 employee 또는 partner", u.ID)
		}
		if _, dup := d.users[u.ID]; dup {
			return nil, fmt.Errorf("%s: 중복된 사용자", u.ID)
		}
		d.users[u.ID] = u
	}
	return d, nil
}

func prefixes(cidrs []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, errors.New("IP 대역 형식 오류: " + c)
		}
		out = append(out, p)
	}
	return out, nil
}

func in(nets []netip.Prefix, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

func (d *Directory) User(id string) (User, bool) { u, ok := d.users[id]; return u, ok }

func (d *Directory) Partner(id string) (*Partner, bool) { p, ok := d.partners[id]; return p, ok }

func (d *Directory) InInternal(ip string) bool { return in(d.internal, ip) }

// InAnyRBS 는 어느 협력사든 등록된 지정 장소 IP 인지 본다.
func (d *Directory) InAnyRBS(ip string) bool {
	for i := range d.Partners {
		if d.Partners[i].InRBS(ip) {
			return true
		}
	}
	return false
}

func (p *Partner) InRBS(ip string) bool { return in(p.nets, ip) }

// ContractActive 는 계약 종료일 당일까지 유효로 본다.
func (p *Partner) ContractActive(now time.Time) bool {
	end, _ := time.Parse("2006-01-02", p.ContractEnd)
	return now.Before(end.Add(24 * time.Hour))
}

// Usable 은 지금 이 사용자가 시스템을 쓸 수 있는지(퇴직, 계약 종료 반영) 본다.
func (d *Directory) Usable(id string, now time.Time) (User, bool) {
	u, ok := d.users[id]
	if !ok || u.Disabled {
		return u, false
	}
	if u.Type == "partner" {
		p := d.partners[u.Partner]
		if p == nil || !p.ContractActive(now) {
			return u, false
		}
	}
	return u, true
}
