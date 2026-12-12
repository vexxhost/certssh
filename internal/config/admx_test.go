package config

import (
	"encoding/xml"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

type admxElement struct {
	ID        string `xml:"id,attr"`
	ValueName string `xml:"valueName,attr"`
	Required  bool   `xml:"required,attr"`
}

type admx struct {
	Policies []struct {
		Name         string        `xml:"name,attr"`
		Key          string        `xml:"key,attr"`
		ValueName    string        `xml:"valueName,attr"`
		Presentation string        `xml:"presentation,attr"`
		Text         []admxElement `xml:"elements>text"`
		Enum         []admxElement `xml:"elements>enum"`
	} `xml:"policies>policy"`
}

type adml struct {
	Strings []struct {
		ID string `xml:"id,attr"`
	} `xml:"resources>stringTable>string"`
	Presentations []struct {
		ID    string `xml:"id,attr"`
		Inner string `xml:",innerxml"`
	} `xml:"resources>presentationTable>presentation"`
}

// The templates and certssh must agree on every registry value, and the
// templates must resolve: Intune rejects an import that refers to a string
// or presentation it does not define.
func TestADMXMatchesThePolicyReader(t *testing.T) {
	admxData, err := os.ReadFile("../../packaging/windows/admx/certssh.admx")
	if err != nil {
		t.Fatal(err)
	}
	admlData, err := os.ReadFile("../../packaging/windows/admx/en-US/certssh.adml")
	if err != nil {
		t.Fatal(err)
	}
	var x admx
	var l adml
	if err := xml.Unmarshal(admxData, &x); err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(admlData, &l); err != nil {
		t.Fatal(err)
	}

	presentations := map[string]string{}
	for _, p := range l.Presentations {
		presentations[p.ID] = p.Inner
	}
	written := map[string]bool{}
	for _, p := range x.Policies {
		if `HKLM\`+p.Key != PolicyKey {
			t.Errorf("policy %s writes to %s, not %s", p.Name, p.Key, PolicyKey)
		}
		if p.ValueName != "" {
			written[p.ValueName] = true
		}
		elements := append(append([]admxElement{}, p.Text...), p.Enum...)
		for _, e := range elements {
			written[e.ValueName] = true
			if e.ValueName == policyOwnerField && (p.Name != "PersonalKeys" || e.Required) {
				t.Errorf("%s must be optional within PersonalKeys", e.ValueName)
			}
			ref := strings.TrimSuffix(strings.TrimPrefix(p.Presentation, "$(presentation."), ")")
			if !strings.Contains(presentations[ref], `refId="`+e.ID+`"`) {
				t.Errorf("policy %s: element %s has no control in presentation %q", p.Name, e.ID, ref)
			}
		}
	}
	for _, v := range PolicyValues {
		if !written[v] {
			t.Errorf("certssh reads %s, which no policy sets", v)
		}
		delete(written, v)
	}
	for v := range written {
		t.Errorf("a policy sets %s, which certssh does not read", v)
	}

	var strs []string
	for _, s := range l.Strings {
		strs = append(strs, s.ID)
	}
	for _, m := range regexp.MustCompile(`\$\((string|presentation)\.([A-Za-z0-9_]+)\)`).FindAllStringSubmatch(string(admxData), -1) {
		if m[1] == "string" && !slices.Contains(strs, m[2]) {
			t.Errorf("the ADML defines no string %s", m[2])
		}
		if _, ok := presentations[m[2]]; m[1] == "presentation" && !ok {
			t.Errorf("the ADML defines no presentation %s", m[2])
		}
	}
}
