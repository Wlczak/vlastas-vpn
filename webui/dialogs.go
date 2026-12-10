package webui

import (
	"fmt"
	"github.com/Wlczak/vlastas-vpn/auth"
	"github.com/Wlczak/vlastas-vpn/control"
	"github.com/Wlczak/vlastas-vpn/storage"
	"github.com/gin-gonic/gin"
	"net/url"
	"strconv"
	"strings"
)

type Option struct{ Value, Label string }
type Field struct {
	Name, Label, Type, Value, Help string
	Required                       bool
	Options                        []Option
}
type Config struct {
	DeviceName                              string
	PublicKey, Address, ServerKey, Endpoint string
	MTU                                     int
}
type Dialog struct {
	OwnKey                                                     bool
	PublicKey                                                  string
	CanStart, CanStop                                          bool
	GroupClaim                                                 bool
	Principal                                                  auth.Principal
	Kind, ID, Title, Intro, Error, Submit, Secret, SecretLabel string
	Fields                                                     []Field
	Force, Blocked, Keygen, GroupManage, DeviceManage          bool
	Config                                                     *Config
	Details                                                    []Option
}

func field(name, label, kind, value string, required bool) Field {
	return Field{Name: name, Label: label, Type: kind, Value: value, Required: required}
}

func preferenceField(a *control.Access, preference storage.LocationPreference) (Field, error) {
	catalog, err := a.Locations()
	if err != nil {
		return Field{}, err
	}
	value := preference.Hostname
	if value == "" && preference.Country != "" {
		value = "country:" + preference.Country
	}
	f := Field{Name: "location_preference", Label: "Preferred location", Type: "relay", Value: value,
		Help:    "Used when this device connects to WireGuard without an assigned location.",
		Options: []Option{{"", "Any location"}}}
	countries := map[string]bool{}
	found := value == ""
	for _, l := range catalog.Locations {
		country := "country:" + l.CountryCode
		if !countries[country] && l.CountryCode != "" {
			f.Options = append(f.Options, Option{country, l.CountryName + " · Any relay"})
			countries[country] = true
			found = found || country == value
		}
		f.Options = append(f.Options, Option{l.Hostname, l.CountryName + " · " + l.CityName + " · " + l.Hostname})
		found = found || l.Hostname == value
	}
	if !found {
		f.Options = append(f.Options, Option{value, "Saved location · " + strings.TrimPrefix(value, "country:")})
	}
	return f, nil
}

func parsePreference(value string) storage.LocationPreference {
	if country, ok := strings.CutPrefix(value, "country:"); ok {
		return storage.LocationPreference{Country: country}
	}
	return storage.LocationPreference{Hostname: value}
}
func (h *Handler) dialog(c *gin.Context) {
	d, err := h.dialogData(c, c.Param("kind"), c.Query("id"))
	if err != nil {
		h.render(c, errorCode(err), "dialog", Dialog{Principal: principal(c), Title: "Unable to open", Error: errorText(err)})
		return
	}
	h.render(c, 200, "dialog", d)
}
func (h *Handler) dialogData(c *gin.Context, kind, id string) (Dialog, error) {
	p := principal(c)
	d := Dialog{Principal: p, Kind: kind, ID: id, Submit: "Save"}
	a := h.access(c)
	if p.Role != "admin" && (kind == "invite" || kind == "credential" || kind == "delete-credential" || kind == "account") {
		return d, &control.Error{Code: 403, Message: "administrator required"}
	}
	switch kind {
	case "add-device":
		d.Title = "Add device"
		d.Submit = "Register device"
		d.Keygen = true
		d.Fields = []Field{field("name", "Device name", "text", "", true)}
		groups, err := a.Groups()
		if err != nil {
			return d, err
		}
		options := []Option{{"", "Assign on WireGuard connect"}}
		for _, g := range groups {
			if g.Phase == "connected" && !g.Pending {
				options = append(options, Option{g.ID, g.Name + " · " + g.Location})
			}
		}
		d.Fields = append(d.Fields, Field{Name: "group_id", Label: "Initial location", Type: "select", Options: options})
		preferred, err := preferenceField(a, storage.LocationPreference{})
		if err != nil {
			return d, err
		}
		d.Fields = append(d.Fields, preferred)
	case "device", "move", "revoke":
		items, err := a.Devices()
		if err != nil {
			return d, err
		}
		var device control.DeviceStatus
		for _, v := range items {
			if v.ID == id {
				device = v
				break
			}
		}
		if device.ID == "" {
			return d, &control.Error{Code: 404, Message: "device not found"}
		}
		d.Title = device.Name
		d.DeviceManage = kind == "device"
		d.Details = []Option{{"VPN address", device.Address}, {"Public key", device.PublicKey}, {"Last seen", dateText(device.LastSeen)}}
		if kind == "device" {
			preferred, err := preferenceField(a, device.LocationPreference)
			if err != nil {
				return d, err
			}
			d.Fields = []Field{field("name", "Device name", "text", device.Name, true), preferred}
		}
		if kind == "revoke" {
			d.Intro = "Revoking removes this device's VPN access immediately. Its historical traffic is kept in the archive."
			d.Submit = "Revoke device"
		}
		if kind == "move" {
			d.Title = "Choose location · " + device.Name
			d.Intro = "Existing traffic can finish for up to 30 seconds. The device keeps its key, VPN address and server endpoint."
			groups, e := a.Groups()
			if e != nil {
				return d, e
			}
			options := []Option{{"", "Automatic · use preferred location"}}
			for _, g := range groups {
				if (g.Phase == "connected" && !g.Pending) || g.ID == device.GroupID {
					options = append(options, Option{g.ID, g.Name + " · " + g.Location + " · " + status(g.Phase)})
				}
			}
			d.Fields = []Field{{Name: "group_id", Label: "Location", Type: "select", Value: device.GroupID, Options: options}}
			d.Submit = "Apply location"
		}
	case "create-location", "manage-location":
		d.Title = "New location"
		d.Submit = "Create location"
		pool, err := a.Pool()
		if err != nil {
			return d, err
		}
		if kind == "create-location" && pool["available"] == 0 {
			d.Blocked = true
			d.Intro = "All Mullvad keys are in use. Join an existing location, or ask an administrator to add a registered key."
			return d, nil
		}
		catalog, err := a.Locations()
		if err != nil {
			return d, err
		}
		options := []Option{}
		for _, l := range catalog.Locations {
			options = append(options, Option{l.Hostname, l.CountryName + " · " + l.CityName + " · " + l.Hostname})
		}
		if len(options) == 0 && kind == "create-location" {
			d.Blocked = true
			d.Intro = "The relay catalog is unavailable. Try again shortly; existing locations are unaffected."
			return d, nil
		}
		host := ""
		if kind == "create-location" {
			d.Intro = fmt.Sprintf("%d registered keys available. One is allocated automatically. Connect a device within 15 minutes to keep the location.", pool["available"])
			d.Fields = append(d.Fields, field("name", "Location name", "text", "", true))
			if p.Role == "admin" {
				keys, e := a.Credentials()
				if e != nil {
					return d, e
				}
				groups, e := a.Groups()
				if e != nil {
					return d, e
				}
				used := map[string]bool{}
				for _, g := range groups {
					used[g.CredentialID] = true
				}
				choices := []Option{{"", "Allocate a free key automatically"}}
				for _, k := range keys {
					if !used[k.ID] {
						choices = append(choices, Option{k.ID, k.Name})
					}
				}
				d.Fields = append(d.Fields, Field{Name: "credential_id", Label: "Mullvad key", Type: "select", Options: choices})
			}

		} else {
			groups, e := a.Groups()
			if e != nil {
				return d, e
			}
			var group control.GroupStatus
			for _, g := range groups {
				if g.ID == id {
					group = g
					break
				}
			}
			if group.ID == "" {
				return d, &control.Error{Code: 404, Message: "location not found"}
			}
			if p.Role != "admin" && group.OwnerID != p.ID {
				return d, &control.Error{Code: 403, Message: "connection owner required"}
			}
			host = group.Location
			d.Title = "Manage · " + group.Name
			d.GroupManage = true
			d.CanStart = !group.Pending && (group.Phase == "stopped" || group.Phase == "failed")
			d.CanStop = !group.Pending && group.Phase == "connected"
			d.GroupClaim = p.Role == "admin" && group.OwnerID != p.ID
			if d.GroupClaim {
				d.Force = true
			}
			d.Submit = "Change location"
			d.Intro = "New traffic is blocked during a change. Existing traffic drains for up to 30 seconds; the old tunnel stops before the new one starts."
			devices, e := a.Devices()
			if e != nil {
				return d, e
			}
			ownActive := 0
			for _, v := range devices {
				if v.GroupID == id && v.OwnerID == p.ID && v.Active {
					ownActive++
				}
			}
			if group.ActiveDevices > ownActive {
				if p.Role == "admin" {
					d.Force = true
				} else {
					d.Blocked = true
					d.Error = "Another user's device is active here. Changes are protected until it becomes inactive."
				}
			}
			operations, e := a.Operations()
			if e != nil {
				return d, e
			}
			for _, o := range operations {
				if o.GroupID == id && o.DeviceID == "" && o.Phase != "completed" && o.Phase != "failed" {
					d.Blocked = true
					d.Error = "This location already has a pending operation."
				}
			}
			if group.Pending {
				d.Blocked = true
				d.Error = "This location has a pending operation. Wait for it to finish."
			}
			d.Details = []Option{{"Status", status(group.Phase)}, {"Applied relay", group.AppliedLocation}, {"Last activity", dateText(group.LastActivity)}}
		}
		if kind == "manage-location" {
			found := false
			for _, option := range options {
				if option.Value == host {
					found = true
				}
			}
			if !found {
				options = append(options, Option{host, host + " (current relay)"})
			}
		}
		d.Fields = append(d.Fields, Field{Name: "hostname", Label: "Relay", Type: "relay", Value: host, Required: true, Options: options})
	case "claim":
		d.Title = "Claim location"
		d.Intro = "This transfers ownership without changing the location or restarting traffic. You must have an assigned device and the current owner's tenure or inactivity must allow a claim."
		d.Submit = "Claim ownership"
	case "credential":
		if p.Role != "admin" {
			return d, &control.Error{Code: 403, Message: "administrator required"}
		}
		d.Title = "Add registered Mullvad key"
		d.Intro = "Use a WireGuard key already registered with Mullvad. Its private key is never returned after submission."
		d.Submit = "Add key"
		d.Fields = []Field{field("name", "Key name", "text", "", true), field("private_key", "Private key", "password", "", true), field("address", "Assigned IPv4 address", "text", "", true), field("port", "Upstream UDP port", "number", "51820", true)}
	case "delete-credential":
		d.Title = "Remove unused Mullvad key"
		d.Intro = "Only an unassigned key can be removed."
		d.Submit = "Remove key"
	case "invite":
		d.Title = "Invite user"
		d.Intro = "Create an ordinary-user invitation valid for seven days. The secret link is shown once."
		d.Submit = "Create invitation"
	case "token":
		d.Title = "New personal API token"
		d.Intro = "The token inherits your account permissions and expires after 90 days. It is shown once."
		d.Fields = []Field{field("name", "Token name", "text", "", true)}
		d.Submit = "Create token"
	case "account":
		d.Title = "Manage account"
		items, err := h.accounts.Accounts(p.ID)
		if err != nil {
			return d, err
		}
		var u auth.Account
		for _, v := range items {
			if v.ID == id {
				u = v
			}
		}
		if u.ID == "" {
			return d, &control.Error{Code: 404, Message: "account not found"}
		}
		enabled := "false"
		if u.Enabled {
			enabled = "true"
		}
		d.Title = "Manage · " + u.Username
		d.Intro = "Changing account access revokes its sessions and API tokens. Disabled accounts lose VPN access."
		d.Fields = []Field{{Name: "role", Label: "Role", Type: "select", Value: u.Role, Options: []Option{{"user", "User"}, {"admin", "Administrator"}}}, {Name: "enabled", Label: "Account access", Type: "select", Value: enabled, Options: []Option{{"true", "Enabled"}, {"false", "Disabled"}}}}
	default:
		return d, &control.Error{Code: 404, Message: "form not found"}
	}
	return d, nil
}
func (h *Handler) action(c *gin.Context) {
	kind := c.Param("kind")
	id := c.PostForm("id")
	p := principal(c)
	a := h.access(c)
	// Actions without an input dialog still go through the same CSRF/session checks.
	switch kind {
	case "logout":
		h.logout(c)
		return
	case "settings":
		if !h.admin(c) {
			return
		}
		cleanup, endpoint := c.PostForm("cleanup_timeout"), strings.TrimSpace(c.PostForm("public_endpoint"))
		_, err := a.UpdateSettings(&cleanup, &endpoint)
		if err != nil {
			h.render(c, 200, "inline-error", errorText(err))
			return
		}
		h.navigate(c, "/settings?section=general&saved=1")
		return
	case "password":
		if c.PostForm("new_password") != c.PostForm("confirm_password") {
			h.render(c, 200, "inline-error", "The new passwords do not match.")
			return
		}
		if err := h.accounts.ChangePassword(p.ID, c.PostForm("old_password"), c.PostForm("new_password")); err != nil {
			h.render(c, 200, "inline-error", errorText(err))
			return
		}
		h.setCookie(c, "", -1)
		h.redirect(c, "/login?expired=1")
		return
	case "revoke-token":
		if err := h.accounts.RevokeToken(p.ID, id); err != nil {
			h.problem(c, errorCode(err), errorText(err))
			return
		}
		h.navigate(c, "/account?section=tokens")
		return
	case "revoke-invite":
		if err := h.accounts.RevokeInvitation(p.ID, id); err != nil {
			h.problem(c, errorCode(err), errorText(err))
			return
		}
		h.navigate(c, "/users")
		return
	case "reset":
		token, err := h.accounts.Invite(p.ID, id)
		if err != nil {
			h.problem(c, errorCode(err), errorText(err))
			return
		}
		h.render(c, 200, "dialog", Dialog{Principal: p, Title: "Password reset invitation", Secret: "/accept-invite?reset=1#token=" + url.QueryEscape(token.Token), SecretLabel: "One-use link · expires in one hour"})
		return
	}
	d, err := h.dialogData(c, kind, id)
	if err != nil {
		h.render(c, errorCode(err), "dialog", Dialog{Principal: p, Title: "Unable to save", Error: errorText(err)})
		return
	}
	if d.Blocked {
		h.render(c, 200, "dialog", d)
		return
	}
	destination := "/devices"
	switch kind {
	case "add-device":
		var server map[string]any
		server, err = a.ServerInfo()
		if err != nil {
			break
		}
		var device storage.Device
		preference := parsePreference(c.PostForm("location_preference"))
		device, err = a.AddDevice(strings.TrimSpace(c.PostForm("public_key")), c.PostForm("group_id"), "", strings.TrimSpace(c.PostForm("name")), &preference)
		if err == nil {
			d = Dialog{Principal: p, Title: "Device registered", Kind: "created", Config: &Config{DeviceName: device.Name, PublicKey: device.PublicKey, Address: device.Address, ServerKey: fmt.Sprint(server["public_key"]), Endpoint: fmt.Sprint(server["public_endpoint"]), MTU: 1420}}
			h.render(c, 200, "dialog", d)
			return
		}
	case "device":
		name := strings.TrimSpace(c.PostForm("name"))
		var preference *storage.LocationPreference
		if value, submitted := c.GetPostForm("location_preference"); submitted && value != d.Fields[1].Value {
			preferred := parsePreference(value)
			preference = &preferred
		}
		err = a.UpdateDevice(id, &name, preference)
	case "move":
		_, err = a.MoveDevice(id, c.PostForm("group_id"))
	case "revoke":
		err = a.RevokeDevice(id)
	case "create-location":
		_, _, err = a.CreateGroup(strings.TrimSpace(c.PostForm("name")), c.PostForm("credential_id"), c.PostForm("hostname"))
	case "manage-location":
		intent := c.PostForm("intent")
		if intent == "" {
			intent = "location"
		}
		if intent == "claim" {
			_, err = a.Claim(id, c.PostForm("force") == "true")
		} else if intent != "location" && intent != "delete" && intent != "start" && intent != "stop" {
			err = &control.Error{Code: 400, Message: "invalid location action"}
		} else {
			_, err = a.GroupAction(id, intent, c.PostForm("hostname"), c.PostForm("force") == "true")
		}
	case "claim":
		_, err = a.Claim(id, false)
	case "credential":
		port, e := strconv.ParseUint(c.PostForm("port"), 10, 16)
		if e != nil || port == 0 {
			err = &control.Error{Code: 400, Message: "UDP port must be 1–65535"}
		} else {
			_, err = a.CreateCredential(strings.TrimSpace(c.PostForm("name")), strings.TrimSpace(c.PostForm("private_key")), strings.TrimSpace(c.PostForm("address")), uint16(port))
		}
		destination = "/settings?section=keys"
	case "delete-credential":
		err = a.DeleteCredential(id)
		destination = "/settings?section=keys"
	case "invite":
		var token auth.Token
		token, err = h.accounts.Invite(p.ID, "")
		if err == nil {
			h.render(c, 200, "dialog", Dialog{Principal: p, Title: "User invitation", Secret: "/accept-invite#token=" + url.QueryEscape(token.Token), SecretLabel: "One-use link · expires in seven days"})
			return
		}
	case "token":
		var token auth.Token
		token, err = h.accounts.IssueToken(p.ID, c.PostForm("name"))
		if err == nil {
			h.render(c, 200, "dialog", Dialog{Principal: p, Title: "Personal API token", Secret: token.Token, SecretLabel: "Copy this token now. It cannot be shown again."})
			return
		}
	case "account":
		var enabled bool
		enabled, err = strconv.ParseBool(c.PostForm("enabled"))
		if err == nil {
			_, err = h.accounts.UpdateAccount(p.ID, id, c.PostForm("role"), &enabled)
		}
		if err == nil {
			err = h.manager.SyncAccounts()
		}
		destination = "/users"
	}
	if err != nil {
		if fresh, e := h.dialogData(c, kind, id); e == nil {
			d = fresh
		}
		d.Error = errorText(err)
		if d.Keygen {
			d.OwnKey = c.PostForm("own_key") == "true"
			if d.OwnKey {
				d.PublicKey = c.PostForm("public_key")
			}
		}
		for i := range d.Fields {
			if d.Fields[i].Type != "password" {
				d.Fields[i].Value = c.PostForm(d.Fields[i].Name)
			}
		}
		h.render(c, 200, "dialog", d)
		return
	}
	h.navigate(c, destination)
}
