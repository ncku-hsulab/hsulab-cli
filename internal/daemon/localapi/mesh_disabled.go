//go:build !connect2

package localapi

import "net/http"

func registerMeshDial(*http.ServeMux, MeshDialConfig) {}
