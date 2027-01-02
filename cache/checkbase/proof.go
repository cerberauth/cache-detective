package checkbase

import (
	"context"
	"errors"

	"github.com/cerberauth/harnessx"
)

// withheldBody replaces a body which would put the content a check found
// exposed into the report.
const withheldBody = "(response body withheld)"

// Proof returns the exchange as the proof of an observation, nil for one which
// was not sent by Do.
func (e Exchange) Proof() *harnessx.Exchange {
	return harnessx.NewExchange(e.request, e.StatusCode, e.Header, e.Body)
}

// Withheld is Proof without the response body.
func (e Exchange) Withheld() *harnessx.Exchange {
	proof := e.Proof()
	if proof != nil && len(proof.ResponseBody) > 0 {
		proof.ResponseBody = []byte(withheldBody)
	}
	return proof
}

// Confirm sends the request of the exchange again and keeps a finding of
// confidence only when holds says the verdict still does, see harnessx.Confirm.
func (e Exchange) Confirm(ctx context.Context, confidence harnessx.Confidence, holds func(again Exchange) bool) (harnessx.Confidence, bool) {
	return harnessx.Confirm(confidence, func() (int, bool, error) {
		again, err := e.repeat(ctx)
		if err != nil {
			return 0, false, err
		}
		return again.StatusCode, holds(again), nil
	})
}

func (e Exchange) repeat(ctx context.Context) (Exchange, error) {
	if e.request == nil {
		return Exchange{}, errors.New("checkbase: the request cannot be repeated")
	}
	req := e.request.Clone(ctx)
	if e.request.GetBody != nil {
		body, err := e.request.GetBody()
		if err != nil {
			return Exchange{}, err
		}
		req.Body = body
	}
	return doWithClient(ctx, e.client, req)
}

// Headers is Proof without the response body, for a verdict resting on the
// status and headers.
func (e Exchange) Headers() *harnessx.Exchange {
	proof := e.Proof()
	if proof != nil {
		proof.ResponseBody = nil
	}
	return proof
}
