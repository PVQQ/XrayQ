package mydispatcher

import (
	"reflect"
	"testing"

	"google.golang.org/protobuf/types/descriptorpb"
)

// A stale generated descriptor embeds old import paths even when Go imports build.
func TestDispatcherDescriptor(t *testing.T) {
	fd := File_app_mydispatcher_config_proto
	if got := fd.Package(); got != "xrayq.app.mydispatcher" {
		t.Fatalf("unexpected protobuf namespace %q", got)
	}
	if got, want := fd.Options().(*descriptorpb.FileOptions).GetGoPackage(), reflect.TypeOf(Config{}).PkgPath(); got != want {
		t.Fatalf("descriptor package %q differs from Go package %q", got, want)
	}
}
