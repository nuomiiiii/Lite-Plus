package admin

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/nuomiiiii/lite/database/auditlog"
	"github.com/nuomiiiii/lite/database/dbcore"
	"github.com/nuomiiiii/lite/database/models"
	"github.com/nuomiiiii/lite/database/trafficledger"
	"github.com/nuomiiiii/lite/web/api"
	"gorm.io/gorm"
)

var errNegativeCalibration = errors.New("negative traffic calibration")

type trafficCalibrationRequest struct {
	// Pointers so a missing key is not the same as an explicit 0.
	// Encoding/json leaves a missing or null field nil and rejects a fractional number.
	TargetUp   *int64 `json:"target_up"`
	TargetDown *int64 `json:"target_down"`
}

func (request trafficCalibrationRequest) usage() (trafficledger.Usage, error) {
	if request.TargetUp == nil || request.TargetDown == nil {
		return trafficledger.Usage{}, errors.New("target_up and target_down are required")
	}
	if *request.TargetUp < 0 || *request.TargetDown < 0 {
		return trafficledger.Usage{}, errNegativeCalibration
	}
	return trafficledger.Usage{Up: *request.TargetUp, Down: *request.TargetDown}, nil
}

func findTrafficCalibrationClient(uuid string) (models.Client, error) {
	var client models.Client
	err := dbcore.GetReadDBInstance().
		Select("uuid", "name", "traffic_reset_day", "traffic_reset_time", "traffic_reset_timezone").
		Where("uuid = ?", uuid).
		First(&client).Error
	return client, err
}

func GetTrafficCalibration(c *gin.Context) {
	client, err := findTrafficCalibrationClient(c.Param("uuid"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		api.RespondError(c, http.StatusNotFound, "服务器不存在")
		return
	}
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "读取服务器失败："+err.Error())
		return
	}
	if _, _, err := trafficledger.CurrentTrafficCycleFor(client, time.Now().UTC()); err != nil {
		api.RespondSuccess(c, gin.H{
			"available": false,
			"client":    client.UUID,
			"reason":    "请先在服务器编辑中设置流量重置日",
		})
		return
	}
	snapshot, err := trafficledger.LoadCalibrationSnapshot(
		c.Request.Context(), dbcore.GetDBInstance(), client, time.Now().UTC(),
	)
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "读取流量校准信息失败："+err.Error())
		return
	}
	if !snapshot.HistoryComplete {
		api.RespondSuccess(c, gin.H{
			"available":        true,
			"history_complete": false,
			"client":           client.UUID,
			"reason":           "当前周期首日流量已超过指标保留期，无法完整还原。请重新校准当前周期。",
			"snapshot":         snapshot,
		})
		return
	}
	api.RespondSuccess(c, gin.H{"available": true, "history_complete": true, "snapshot": snapshot})
}

func UpdateTrafficCalibration(c *gin.Context) {
	var request trafficCalibrationRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		api.RespondError(c, http.StatusBadRequest, "流量校准参数无效："+err.Error())
		return
	}
	usage, err := request.usage()
	if err != nil {
		if errors.Is(err, errNegativeCalibration) {
			api.RespondError(c, http.StatusBadRequest, "校准后的上传和下载流量不能小于 0")
			return
		}
		api.RespondError(c, http.StatusBadRequest, "请同时填写校准后的上传和下载流量")
		return
	}
	client, err := findTrafficCalibrationClient(c.Param("uuid"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		api.RespondError(c, http.StatusNotFound, "服务器不存在")
		return
	}
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "读取服务器失败："+err.Error())
		return
	}
	actor, _ := c.Get("uuid")
	now := time.Now().UTC()
	snapshot, err := trafficledger.CalibrateCurrentCycle(
		c.Request.Context(),
		dbcore.GetDBInstance(),
		client,
		usage,
		fmt.Sprint(actor),
		now,
	)
	if err != nil {
		api.RespondError(c, http.StatusBadRequest, "保存流量校准失败："+err.Error())
		return
	}
	name := strings.TrimSpace(client.Name)
	if name == "" {
		name = client.UUID
	}
	auditlog.Event(c.ClientIP(), fmt.Sprint(actor), "warn", "audit.traffic_calibrate", map[string]string{
		"name": name,
		"up":   strconv.FormatInt(usage.Up, 10),
		"down": strconv.FormatInt(usage.Down, 10),
	})
	api.RespondSuccess(c, gin.H{"available": true, "snapshot": snapshot})
}
