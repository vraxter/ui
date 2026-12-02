package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

// AssetNode mirrors the wire projection of a scoped topology asset node.
type AssetNode struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	Public     bool              `json:"public"`
	Drifted    bool              `json:"drifted"`
	ConfigHash string            `json:"config_hash,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// AssetEdge mirrors the wire projection of a directed topology edge.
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

// QueryBlastRadius invokes TopologyService.QueryBlastRadius directly over gRPC
// to calculate bounded BFS impact reachability from rootNodeID.
func (c *Client) QueryBlastRadius(ctx context.Context, rootNodeID string, maxDepth int) (BlastRadiusResult, error) {
	root := strings.TrimSpace(rootNodeID)
	if root == "" {
		return BlastRadiusResult{}, fmt.Errorf("TopologyService.QueryBlastRadius: %w: rootNodeID is required", ErrInvalidArgument)
	}
	if maxDepth <= 0 {
		maxDepth = 3
	}
	resp, err := c.Topology.QueryBlastRadius(ctx, &vraxterv1.QueryBlastRadiusRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		RootNodeId: root,
		MaxDepth:   int32(maxDepth),
	})
	if err != nil {
		return BlastRadiusResult{}, sanitizeRPCError("TopologyService.QueryBlastRadius", err)
	}
	out := BlastRadiusResult{
		RootNodeID:  resp.GetRootNodeId(),
		MaxDepth:    int(resp.GetMaxDepth()),
		Nodes:       make([]AssetNode, 0, len(resp.GetNodes())),
		Edges:       make([]AssetEdge, 0, len(resp.GetEdges())),
		DepthByNode: make(map[string]int, len(resp.GetDepthByNode())),
	}
	for _, n := range resp.GetNodes() {
		out.Nodes = append(out.Nodes, protoToAssetNode(n))
	}
	for _, e := range resp.GetEdges() {
		out.Edges = append(out.Edges, AssetEdge{
			SourceID: e.GetSrcNodeId(),
			TargetID: e.GetDstNodeId(),
			Relation: e.GetRelation(),
		})
	}
	for id, depth := range resp.GetDepthByNode() {
		out.DepthByNode[id] = int(depth)
	}
	return out, nil
}

// GetTopologyNode retrieves a single scoped AssetNode via TopologyService.GetNode.
func (c *Client) GetTopologyNode(ctx context.Context, nodeID string) (AssetNode, error) {
	id := strings.TrimSpace(nodeID)
	if id == "" {
		return AssetNode{}, fmt.Errorf("TopologyService.GetNode: %w: nodeID is required", ErrInvalidArgument)
	}
	resp, err := c.Topology.GetNode(ctx, &vraxterv1.GetNodeRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		NodeId:     id,
	})
	if err != nil {
		return AssetNode{}, sanitizeRPCError("TopologyService.GetNode", err)
	}
	return protoToAssetNode(resp.GetNode()), nil
}

// UpsertTopologySnapshot reconciles a discovery snapshot via TopologyService.UpsertSnapshot.
func (c *Client) UpsertTopologySnapshot(ctx context.Context, nodes []*vraxterv1.AssetNode, edges []*vraxterv1.AssetEdge) (*vraxterv1.DriftDelta, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("TopologyService.UpsertSnapshot: %w: at least one node is required", ErrInvalidArgument)
	}
	resp, err := c.Topology.UpsertSnapshot(ctx, &vraxterv1.UpsertSnapshotRequest{
		TenantId:   c.scope.TenantID,
		VerticalId: c.scope.VerticalID,
		Nodes:      nodes,
		Edges:      edges,
	})
	if err != nil {
		return nil, sanitizeRPCError("TopologyService.UpsertSnapshot", err)
	}
	return resp.GetDelta(), nil
}

func protoToAssetNode(n *vraxterv1.AssetNode) AssetNode {
	if n == nil {
		return AssetNode{}
	}
	var attrs map[string]string
	if raw := n.GetAttributesJson(); len(raw) > 0 {
		var generic map[string]any
		if json.Unmarshal(raw, &generic) == nil && len(generic) > 0 {
			attrs = make(map[string]string, len(generic))
			for k, v := range generic {
				attrs[k] = fmt.Sprint(v)
			}
		}
	}
	name := n.GetNodeId()
	if attrs != nil && strings.TrimSpace(attrs["name"]) != "" {
		name = strings.TrimSpace(attrs["name"])
	}
	return AssetNode{
		ID:         n.GetNodeId(),
		Kind:       n.GetKind(),
		Name:       name,
		Public:     n.GetExposedPublic(),
		Drifted:    n.GetDrifted(),
		ConfigHash: n.GetConfigHash(),
		Attributes: attrs,
	}
}
