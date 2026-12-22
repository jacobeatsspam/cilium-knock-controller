package controller

import (
	"context"
	"log/slog"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
)

// WatchGrants wakes the expiry scheduler after an operator edits the grant store.
// Each attachment triggers a fresh read to cover any events missed on reconnect.
func (c *Controller) WatchGrants(ctx context.Context, client dynamic.Interface, namespace string) {
	maps := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}).Namespace(namespace)
	options := metav1.ListOptions{FieldSelector: fields.OneTermEqualSelector("metadata.name", stateName).String()}
	delay := time.Second
	for ctx.Err() == nil {
		stream, err := maps.Watch(ctx, options)
		if err == nil {
			connected := time.Now()
			c.Invalidate()
			c.consumeGrantChanges(ctx, stream)
			if time.Since(connected) >= time.Minute {
				delay = time.Second
			}
		} else if ctx.Err() == nil {
			slog.Warn("cannot watch grant ConfigMap", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			delay = min(delay*2, 30*time.Second)
		}
	}
}

func (c *Controller) consumeGrantChanges(ctx context.Context, stream watch.Interface) {
	defer stream.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-stream.ResultChan():
			if !ok || event.Type == watch.Error {
				return
			}
			switch event.Type {
			case watch.Added, watch.Modified, watch.Deleted:
				c.Invalidate()
			}
		}
	}
}
