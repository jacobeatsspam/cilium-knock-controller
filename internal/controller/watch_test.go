package controller

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/watch"
	clienttesting "k8s.io/client-go/testing"
)

func TestGrantWatchWakesSchedulerOnAttachEditAndDelete(t *testing.T) {
	client := testState("{}")
	stream := watch.NewRaceFreeFake()
	client.PrependWatchReactor("configmaps", func(action clienttesting.Action) (bool, watch.Interface, error) {
		fields := action.(clienttesting.WatchAction).GetWatchRestrictions().Fields
		if action.GetNamespace() != "test" || fields.String() != "metadata.name=knock-grants" {
			t.Errorf("unexpected grant watch namespace or selector: %s, %s", action.GetNamespace(), fields)
		}
		return true, stream, nil
	})
	c := New(client, "test", nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.WatchGrants(ctx, client, "test")
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("grant watch did not stop")
		}
	})
	wait := func() {
		t.Helper()
		select {
		case <-c.wake:
		case <-time.After(2 * time.Second):
			t.Fatal("grant watch did not signal scheduler")
		}
	}
	wait()
	obj := &unstructured.Unstructured{}
	stream.Modify(obj)
	wait()
	stream.Delete(obj)
	wait()
}
