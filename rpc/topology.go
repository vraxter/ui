package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

// BlastRadiusQueryEventKind is the canonical Fast-Path query event kind used to
// request a bounded topology blast-radius BFS over EventService.IngestEvent.
const BlastRadiusQueryEventKind = "topology.blast_radius.query"

// AssetNode mirrors the wire JSON projection of a scoped topology asset node.
type AssetNode struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	Public     bool              `json:"public"`
	Drifted    bool              `json:"drifted"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// AssetEdge mirrors the wire JSON projection of a directed topology edge.
type AssetEdge struct {
	SourceID string `json:"source_id"`
	TargetID string `json:"target_id"`
	Relation string `json:"relation"`
}

// BlastRadiusResult captures bounded BFS reachability from RootNodeID.
type BlastRadiusResult struct {
	RootNodeID  string         `json:"root_node_id"`
	MaxDepth    int            `json:"max_depth"`
	Nodes       []AssetNode    `json:"nodes"`
	Edges       []AssetEdge    `json:"edges"`
	DepthByNode map[string]int `json:"depth_by_node"`
}

// QueryBlastRadius requests a bounded topology blast-radius calculation over
// the synchronous EventService.IngestEvent wire contract without importing core internals.
func (c *Client) QueryBlastRadius(ctx context.Context, rootNodeID string, maxDepth int) (BlastRadiusResult, error) {
	root := strings.TrimSpace(rootNodeID)
	if root == "" {
		return BlastRadiusResult{}, fmt.Errorf("QueryBlastRadius: %w: rootNodeID is required", ErrInvalidArgument)
	}
	if maxDepth <= 0 {
		maxDepth = 3
	}
	payload, err := json.Marshal(struct {
		RootNodeID string `json:"root_node_id"`
		MaxDepth   int    `json:"max_depth"`
	}{RootNodeID: root, MaxDepth: maxDepth})
	if err != nil {
		return BlastRadiusResult{}, fmt.Errorf("QueryBlastRadius: %w", ErrInvalidArgument)
	}

	resp, err := c.IngestEvent(ctx, &vraxterv1.Event{
		Source:      "vraxter-ui",
		Kind:        BlastRadiusQueryEventKind,
		PayloadJson: payload,
	}, true)
	if err != nil {
		return BlastRadiusResult{}, err
	}
	if len(resp.GetResults()) == 0 {
		return BlastRadiusResult{}, fmt.Errorf("QueryBlastRadius: %w: no topology result returned", ErrNotFound)
	}
	first := resp.GetResults()[0]
	if first.GetErrorCode() != "" || strings.EqualFold(first.GetStatus(), "failed") {
		return BlastRadiusResult{}, fmt.Errorf("QueryBlastRadius: %w: %s", ErrFailedPrecondition, scrubErrorDetail(first.GetErrorMessage()))
	}
	var out BlastRadiusResult
	if err := json.Unmarshal(first.GetOutputJson(), &out); err != nil {
		return BlastRadiusResult{}, fmt.Errorf("QueryBlastRadius: %w: malformed topology response", ErrInternal)
	}
	return out, nil
}
