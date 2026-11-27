//! 轨迹数据结构，序列化键名与协议逐字段一致。

#![allow(non_snake_case)]

use serde::Serialize;
use crate::location::Coordinate;

#[derive(Serialize, Clone, Debug)]
pub struct GenPoint {
    pub id: i64,
    pub flag: i64,
    pub lat: f64,
    pub lng: f64,
    pub gLat: f64,
    pub gLng: f64,
    pub speed: f64,
    pub avgSpeed: f64,
    pub radius: f64,
    pub accuracy: f64,
    #[serde(rename = "type")]
    pub ptype: i64,
    pub locType: i64,
    pub hasAltitude: bool,
    pub totalTime: i64,
    pub totalDis: f64,
    pub validDis: f64,
    pub validTime: i64,
    pub steps: i64,
    pub stepDistance: f64,
    pub gainTime: String,
    pub gainTimeMs: i64,
    pub queueNum: i64,
    pub coorType: String,
    pub bdA: f64,
    pub bdD: f64,
    pub bdS: f64,
    pub bdG: i64,
    pub count: i64,
    pub dtr: f64,
    pub state: i64,
    pub locationId: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct TenWindow {
    pub time: i64,
    pub value: f64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Segment {
    pub totalTime: i64,
    pub distance: i64,
    pub startTime: i64,
    pub endTime: i64,
    pub avgSpeed: f64,
    pub avgStep: i64,
    pub state: i64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Track {
    pub totalTime: i64,
    pub totalDistance: f64,
    pub validDistance: f64,
    pub validTime: i64,
    pub startTime: i64,
    pub startLatitude: f64,
    pub startLongitude: f64,
    pub locations: Vec<GenPoint>,
    pub totalSteps: i64,
    pub speedPerTenSec: Vec<TenWindow>,
    pub stepsPerTenSec: Vec<TenWindow>,
    pub segments: Vec<Segment>,
}

impl Track {
    /// 记录顶层坐标唯一从轨迹首点派生，避免调用方重复传入另一套坐标。
    pub fn start_coordinate(&self) -> Result<Coordinate, String> {
        let first = self.locations.first().ok_or("轨迹不能为空".to_string())?;
        let coordinate = Coordinate::new(self.startLatitude, self.startLongitude, first.accuracy)?;
        let first_coordinate = Coordinate::new(first.gLat, first.gLng, first.accuracy)?;
        if !coordinate.is_near(first_coordinate, 0.0000001) { return Err("轨迹首点与记录顶层坐标不一致".into()); }
        Ok(coordinate)
    }

    pub fn validate_consistency(&self) -> Result<Coordinate, String> {
        // Structural validation only: these are not platform anti-abuse rules.
        if self.totalTime <= 0 || !self.totalDistance.is_finite() || self.totalDistance <= 0.0 {
            return Err("轨迹时长和距离必须为有限正数".into());
        }
        if !self.validDistance.is_finite() || self.validDistance < 0.0
            || self.validDistance > self.totalDistance || self.validTime < 0
            || self.validTime > self.totalTime || self.totalSteps < 0 {
            return Err("轨迹汇总字段无效：有效时长、有效距离或步数越界".into());
        }
        self.totalTime.checked_mul(1000).and_then(|ms| self.startTime.checked_add(ms))
            .ok_or("轨迹时间超出整数表示范围")?;
        for (index, point) in self.locations.iter().enumerate() {
            Coordinate::new(point.gLat, point.gLng, point.accuracy)?;
            let numeric = [point.lat, point.lng, point.speed, point.avgSpeed, point.radius,
                point.totalDis, point.validDis, point.stepDistance, point.bdA,
                point.bdD, point.bdS, point.dtr];
            if numeric.iter().any(|value| !value.is_finite()) {
                return Err(format!("轨迹点 {} 含非有限数值，无法正确序列化", index + 1));
            }
            if point.totalTime < 0 || point.validTime < 0 || point.validTime > point.totalTime
                || point.totalDis < 0.0 || point.validDis < 0.0 || point.validDis > point.totalDis
                || point.steps < 0 || point.radius < 0.0 {
                return Err(format!("轨迹点 {} 的累计字段或定位半径无效", index + 1));
            }
        }
        for window in self.speedPerTenSec.iter().chain(&self.stepsPerTenSec) {
            if window.time <= 0 || !window.value.is_finite() || window.value < 0.0 {
                return Err("统计窗口的时长或数值无效".into());
            }
        }
        for segment in &self.segments {
            if segment.totalTime < 0 || segment.distance < 0 || !segment.avgSpeed.is_finite()
                || segment.endTime < segment.startTime {
                return Err("分段时长、距离或数值无效".into());
            }
        }
        self.start_coordinate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample_track() -> Track {
        let point = GenPoint { id: 1, flag: 1, lat: -1.0, lng: -1.0, gLat: 39.9, gLng: 116.4, speed: 1.0, avgSpeed: 1.0, radius: 3.0, accuracy: 3.0, ptype: 0, locType: 1, hasAltitude: true, totalTime: 1, totalDis: 1.0, validDis: 1.0, validTime: 1, steps: 1, stepDistance: 0.0, gainTime: String::new(), gainTimeMs: 1, queueNum: 0, coorType: "gcj02".into(), bdA: 1.0, bdD: 0.0, bdS: 1.0, bdG: 1, count: 1, dtr: 0.0, state: 0, locationId: String::new() };
        Track { totalTime: 1, totalDistance: 1.0, validDistance: 1.0, validTime: 1, startTime: 1, startLatitude: 39.9, startLongitude: 116.4, locations: vec![point], totalSteps: 1, speedPerTenSec: vec![], stepsPerTenSec: vec![], segments: vec![] }
    }
    #[test] fn top_level_coordinate_is_derived_from_first_point() { assert!(sample_track().validate_consistency().is_ok()); let mut invalid = sample_track(); invalid.startLatitude = 38.9; assert!(invalid.validate_consistency().is_err()); }
    #[test]
    fn rejects_non_finite_numbers_before_json_turns_them_into_null() {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut track = sample_track();
            track.totalDistance = value;
            assert!(track.validate_consistency().is_err());
            let mut track = sample_track();
            track.locations[0].speed = value;
            assert!(track.validate_consistency().is_err());
            let mut track = sample_track();
            track.validDistance = value;
            assert!(track.validate_consistency().is_err());
        }
    }
    #[test]
    fn rejects_time_overflow_without_panicking() {
        let mut track = sample_track();
        track.totalTime = i64::MAX;
        assert!(track.validate_consistency().is_err());
        track.totalTime = 1;
        track.startTime = i64::MAX;
        assert!(track.validate_consistency().is_err());
    }
    #[test]
    fn rejects_impossible_cumulative_bounds() {
        let mut track = sample_track();
        track.validTime = 2;
        assert!(track.validate_consistency().is_err());
        track.validTime = 1;
        track.locations[0].validDis = 2.0;
        assert!(track.validate_consistency().is_err());
        track.locations[0].validDis = 1.0;
        track.totalSteps = -1;
        assert!(track.validate_consistency().is_err());
    }
    #[test]
    fn rejects_invalid_statistical_windows() {
        let mut track = sample_track();
        track.speedPerTenSec.push(TenWindow { time: 10, value: f64::NAN });
        assert!(track.validate_consistency().is_err());
        track.speedPerTenSec[0] = TenWindow { time: 0, value: 1.0 };
        assert!(track.validate_consistency().is_err());
    }
    #[test]
    fn accepts_structurally_valid_existing_output_without_rewriting_it() {
        let track = crate::track::generator::build(3300.0, 1220, 42,
            (38.9, 121.54), 1_788_958_186_123, &[(38.901678, 121.540241),
                (38.902564, 121.541233), (38.900921, 121.542310),
                (38.899823, 121.541010), (38.900455, 121.539512)]);
        let before = serde_json::to_vec(&track).unwrap();
        track.validate_consistency().unwrap();
        assert_eq!(before, serde_json::to_vec(&track).unwrap());
    }
    #[test] fn empty_track_is_rejected() { let mut track = sample_track(); track.locations.clear(); assert!(track.validate_consistency().is_err()); }
}

