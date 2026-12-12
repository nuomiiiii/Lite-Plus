package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func postTrafficCalibration(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	req := httptest.NewRequest(http.MethodPost, "/api/admin/client/missing-client/traffic-calibration", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	ctx.Request = req
	ctx.Params = gin.Params{{Key: "uuid", Value: "missing-client"}}
	UpdateTrafficCalibration(ctx)
	return recorder
}

func TestUpdateTrafficCalibrationRejectsMissingTargets(t *testing.T) {
	cases := []string{
		`{}`,
		`{"target_up":404}`,
		`{"target_down":404}`,
		`{"target_up":null,"target_down":0}`,
		`{"target_up":0,"target_down":null}`,
	}
	for _, body := range cases {
		recorder := postTrafficCalibration(t, body)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("body %s: status %d, want 400, body %s", body, recorder.Code, recorder.Body.String())
		}
		if !strings.Contains(recorder.Body.String(), "请同时填写校准后的上传和下载流量") {
			t.Fatalf("body %s: %s", body, recorder.Body.String())
		}
	}
}

func TestUpdateTrafficCalibrationRejectsNegativeAndFractionalTargets(t *testing.T) {
	negative := postTrafficCalibration(t, `{"target_up":-1,"target_down":0}`)
	if negative.Code != http.StatusBadRequest || !strings.Contains(negative.Body.String(), "不能小于 0") {
		t.Fatalf("negative: %d %s", negative.Code, negative.Body.String())
	}
	fraction := postTrafficCalibration(t, `{"target_up":1.5,"target_down":0}`)
	if fraction.Code != http.StatusBadRequest {
		t.Fatalf("fraction: %d %s", fraction.Code, fraction.Body.String())
	}
}

func TestUpdateTrafficCalibrationAcceptsExplicitZero(t *testing.T) {
	// Both keys present, including 0, pass validation. The client is absent, so
	// the handler reaches the lookup and returns 404 instead of storing a zero target.
	recorder := postTrafficCalibration(t, `{"target_up":0,"target_down":0}`)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("explicit zero: status %d, want 404, body %s", recorder.Code, recorder.Body.String())
	}
	named := postTrafficCalibration(t, `{"target_up":434018365133,"target_down":1}`)
	if named.Code != http.StatusNotFound {
		t.Fatalf("named target: status %d, want 404, body %s", named.Code, named.Body.String())
	}
}
