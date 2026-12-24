package grpc

import (
	"context"

	"github.com/ilpanich/axiam-go-sdk/internal/sendmark"
)

// refreshForReplay runs refresh for a request first sent under mark, and
// answers whether it may be repeated: not if a login, logout or Close of the
// axiam.Client behind refresh happened since it was sent (CONTRACT.md §9
// rule 8). The check needs refresh to pass its ctx, or one derived from it, to
// Client.Refresh.
func refreshForReplay(ctx context.Context, mark *sendmark.Mark, refresh RefreshFunc) error {
	if err := refresh(ctx); err != nil {
		return err
	}
	if mark.Still != nil {
		return mark.Still()
	}
	return nil
}
