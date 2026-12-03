package scan

import (
	"encoding/json"
	"strings"
	"time"
)

type Container struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Image  string `json:"image"`
	State  string `json:"state"`
	Status string `json:"status"`
	Ports  string `json:"ports"`
}

type Image struct {
	ID   string `json:"id"`
	Repo string `json:"repo"`
	Tag  string `json:"tag"`
	Size string `json:"size"`
}

func DockerAvailable() bool { return have("docker") }

func Containers() ([]Container, error) {
	if !have("docker") {
		return nil, nil
	}
	out, err := run(20*time.Second, "docker", "ps", "-a", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	var res []Container
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		if ln == "" {
			continue
		}
		var r map[string]string
		if json.Unmarshal([]byte(ln), &r) != nil {
			continue
		}
		res = append(res, Container{ID: r["ID"], Name: r["Names"], Image: r["Image"], State: r["State"], Status: r["Status"], Ports: r["Ports"]})
	}
	return res, nil
}

func Images() ([]Image, error) {
	if !have("docker") {
		return nil, nil
	}
	out, err := run(20*time.Second, "docker", "images", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	var res []Image
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		var r map[string]string
		if ln == "" || json.Unmarshal([]byte(ln), &r) != nil {
			continue
		}
		res = append(res, Image{ID: r["ID"], Repo: r["Repository"], Tag: r["Tag"], Size: r["Size"]})
	}
	return res, nil
}

// containerByIP maps docker container IPs to names (used to resolve docker-proxy).
func containerByIP() map[string]string {
	m := map[string]string{}
	if !have("docker") {
		return m
	}
	ids, err := run(10*time.Second, "docker", "ps", "-q")
	if err != nil || strings.TrimSpace(ids) == "" {
		return m
	}
	args := append([]string{"inspect", "-f", "{{.Name}} {{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"}, strings.Fields(ids)...)
	out, err := run(10*time.Second, "docker", args...)
	if err != nil {
		return m
	}
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		for _, ip := range f[min(1, len(f)):] {
			m[ip] = strings.TrimPrefix(f[0], "/")
		}
	}
	return m
}
