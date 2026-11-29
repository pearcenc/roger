package broker

import (
	"strconv"
	"strings"
	"testing"
)

func TestIncompatibleSchemaRequiresFreshInstallation(t *testing.T) {
	for _, version := range []int{1, 4, 6, 7, 99} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			b := setupBroker(t)
			b.register(t)
			if _, err := b.store.write.ExecContext(t.Context(), "PRAGMA user_version="+strconv.Itoa(version)); err != nil {
				t.Fatal(err)
			}
			opened, err := Open(t.Context(), b.config.StateDir, b.config.BrokerID)
			if opened != nil {
				_ = opened.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "empty state directory") {
				t.Fatal("incompatible schema accepted", err)
			}
			var saved int
			if err = b.store.read.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&saved); err != nil || saved != version {
				t.Fatal("incompatible schema was modified", err, saved)
			}
		})
	}
}
