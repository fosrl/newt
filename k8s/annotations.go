package k8s

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/fosrl/newt/docker"
	"github.com/fosrl/newt/internal/blueprintenv"
)

const (
	// labelPrefix is the prefix of the Docker-style labels the Pangolin server
	// understands (e.g. pangolin.public-resources.web.full-domain).
	labelPrefix = "pangolin."

	// annotationDomainPrefix is the qualified-name prefix that can be used on
	// Service annotations (e.g. pangolin.net/public-resources.web.full-domain).
	// It exists because the name part of a Kubernetes annotation key is limited
	// to 63 characters, which long resource keys can exceed when written as
	// pangolin.<...> in the bare form.
	annotationDomainPrefix = "pangolin.net/"

	// blueprintAnnotation holds a YAML blueprint snippet for the Service.
	blueprintAnnotation = annotationDomainPrefix + "blueprint"
)

// resourceSections are the top level blueprint sections the server reads from
// container labels.
var resourceSections = map[string]bool{
	"proxy-resources":   true,
	"client-resources":  true,
	"public-resources":  true,
	"private-resources": true,
}

// HasPangolinAnnotations reports whether any annotation is a Pangolin one.
func HasPangolinAnnotations(annotations map[string]string) bool {
	for k := range annotations {
		if strings.HasPrefix(k, labelPrefix) || strings.HasPrefix(k, annotationDomainPrefix) {
			return true
		}
	}
	return false
}

// AnnotationsToLabels converts Service annotations into the Docker-style label
// map that the Pangolin server parses.
//
// Two forms are supported and can be mixed (individual annotations win over the
// YAML blueprint on conflict):
//
//   - Individual annotations, either pangolin.<section>.<key>.<path> or
//     pangolin.net/<section>.<key>.<path>. Kubernetes does not allow '[' or ']'
//     in annotation keys, so array indexes are written as dotted numbers
//     (targets.0.port) and rewritten to targets[0].port here. A target
//     property without an index (targets.port) is the Service's first target.
//   - A pangolin.net/blueprint annotation containing a YAML snippet with the
//     same structure as a blueprint file.
//
// {{env.VAR}} placeholders in annotation values and in the blueprint snippet
// are replaced with Newt's own environment variables, as they are in a
// blueprint file. The snippet is substituted before it is parsed as YAML.
//
// Annotations that are not Pangolin annotations are ignored. Problems with
// individual annotations are returned as warnings and do not abort conversion.
func AnnotationsToLabels(annotations map[string]string) (labels map[string]string, warnings []error) {
	labels = make(map[string]string)

	if raw, ok := annotations[blueprintAnnotation]; ok {
		if err := blueprintToLabels(blueprintenv.Interpolate(raw), labels); err != nil {
			warnings = append(warnings, fmt.Errorf("annotation %s: %w", blueprintAnnotation, err))
		}
	}

	keys := make([]string, 0, len(annotations))
	for k := range annotations {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		if key == blueprintAnnotation {
			continue
		}

		var rest string
		switch {
		case strings.HasPrefix(key, annotationDomainPrefix):
			rest = strings.TrimPrefix(key, annotationDomainPrefix)
		case strings.HasPrefix(key, labelPrefix):
			rest = strings.TrimPrefix(key, labelPrefix)
		default:
			continue
		}

		label, err := normalizeKey(rest)
		if err != nil {
			warnings = append(warnings, fmt.Errorf("annotation %s: %w", key, err))
			continue
		}
		labels[label] = blueprintenv.Interpolate(annotations[key])
	}

	return labels, warnings
}

// normalizeKey turns "<section>.<key>.<path>" (dotted indexes) into the full
// "pangolin.<section>.<key>.<path>" label with bracketed indexes.
func normalizeKey(rest string) (string, error) {
	segments := strings.Split(rest, ".")
	if len(segments) < 3 || !resourceSections[segments[0]] {
		return "", fmt.Errorf("expected <section>.<resource>.<property> where section is one of proxy-resources, client-resources, public-resources or private-resources")
	}

	// segments[0] is the section and segments[1] the resource key. A numeric
	// resource key is a name, not an index, so only rewrite from the property
	// path onwards. The property path cannot start with an index.
	if isIndex(segments[2]) {
		return "", fmt.Errorf("property name cannot be a number")
	}
	out := []string{segments[0], segments[1], segments[2]}
	// targets.<property> without an index is the Service's own target.
	if segments[2] == "targets" && len(segments) > 3 && !isIndex(segments[3]) {
		out[2] += "[0]"
	}
	for _, seg := range segments[3:] {
		if isIndex(seg) {
			out[len(out)-1] += "[" + seg + "]"
			continue
		}
		out = append(out, seg)
	}

	return labelPrefix + strings.Join(out, "."), nil
}

func isIndex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// targetLabel matches pangolin.<section>.<resource>.targets[<index>]<rest>.
var targetLabel = regexp.MustCompile(`^(pangolin\.[^.]+\.[^.]+\.targets)\[(\d+)\](.*)$`)

// nameTargets gives every target without a name a default one: base
// (<namespace>/<service>) for the Service's first target and base/<index> for
// the others. Pangolin matches named targets by name rather than position, so
// a Service coming or going leaves the other targets alone. Indexes here are
// still local to the Service, and a target's name does not depend on how many
// other targets the Service has, so adding a second target to a Service does
// not rename its first.
func nameTargets(labels map[string]string, base string) {
	named := make(map[string]bool) // targets[<index>] label prefix -> seen
	for key := range labels {
		m := targetLabel.FindStringSubmatch(key)
		if m == nil {
			continue
		}
		prefix := m[1] + "[" + m[2] + "]"
		if named[prefix] {
			continue
		}
		named[prefix] = true
		nameKey := prefix + ".name"
		if _, ok := labels[nameKey]; ok {
			continue
		}
		if idx, err := strconv.Atoi(m[2]); err == nil && idx == 0 {
			labels[nameKey] = base
		} else {
			labels[nameKey] = base + "/" + m[2]
		}
	}
}

// renumberTargets makes target indexes local to each Service. Every
// resource's targets get consecutive indexes across all Services, in list
// order, so several Services can each add targets to a shared resource
// without coordinating indexes. A Service that is not deployed leaves no gap,
// which matters because the server rejects a resource with an empty target.
func renumberTargets(containers []docker.Container) {
	next := make(map[string]int) // targets label prefix -> next free index
	for i := range containers {
		labels := containers[i].Labels

		used := make(map[string][]int) // targets label prefix -> local indexes
		for key := range labels {
			if m := targetLabel.FindStringSubmatch(key); m != nil {
				if idx, err := strconv.Atoi(m[2]); err == nil {
					used[m[1]] = append(used[m[1]], idx)
				}
			}
		}
		if len(used) == 0 {
			continue
		}

		remap := make(map[string]map[int]int, len(used))
		for prefix, idxs := range used {
			sort.Ints(idxs)
			remap[prefix] = make(map[int]int)
			for _, idx := range idxs {
				if _, ok := remap[prefix][idx]; !ok {
					remap[prefix][idx] = next[prefix]
					next[prefix]++
				}
			}
		}

		renumbered := make(map[string]string, len(labels))
		for key, value := range labels {
			if m := targetLabel.FindStringSubmatch(key); m != nil {
				if idx, err := strconv.Atoi(m[2]); err == nil {
					key = m[1] + "[" + strconv.Itoa(remap[m[1]][idx]) + "]" + m[3]
				}
			}
			renumbered[key] = value
		}
		containers[i].Labels = renumbered
	}
}

// blueprintToLabels flattens a YAML blueprint snippet into labels.
func blueprintToLabels(raw string, labels map[string]string) error {
	var doc map[string]interface{}
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return fmt.Errorf("invalid YAML: %w", err)
	}

	var firstErr error
	for section, v := range doc {
		if !resourceSections[section] {
			if firstErr == nil {
				firstErr = fmt.Errorf("unsupported top level key %q", section)
			}
			continue
		}
		resources, ok := v.(map[string]interface{})
		if !ok {
			if firstErr == nil {
				firstErr = fmt.Errorf("%q must be a map of resources", section)
			}
			continue
		}
		for resourceKey, cfg := range resources {
			flatten(labelPrefix+section+"."+resourceKey, cfg, labels)
		}
	}
	return firstErr
}

// flatten writes the leaves of v into out using dotted keys and [N] indexes.
func flatten(prefix string, v interface{}, out map[string]string) {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, child := range t {
			flatten(prefix+"."+k, child, out)
		}
	case []interface{}:
		for i, child := range t {
			flatten(prefix+"["+strconv.Itoa(i)+"]", child, out)
		}
	case nil:
		// nothing to set
	case string:
		out[prefix] = t
	default:
		out[prefix] = fmt.Sprint(t)
	}
}
