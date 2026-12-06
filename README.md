![Magnolia](img/IMG_8978_resize.png)

# Magnolia

> 스마트폰 **알림을 받아 처리한 뒤 카카오톡으로 전달해 주는** API 서버와 Android 앱입니다. (일시중단)
> *An API server and Android app that process notifications and forward them to KakaoTalk. (On hold)*

## 1. 소개

여러 앱에서 오는 알림을 한곳에서 처리해, 자주 쓰는 메신저(카카오톡)로 받아 볼 수 있으면 편리하겠다는 생각에서 시작했습니다.

## 2. 목표

알림을 수집하는 앱, 이를 처리하는 서버, 카카오톡으로 전달하는 흐름을 하나로 연결합니다.

## 3. 구현 과정

- `android-app/`: 알림을 받아 서버로 보내는 Android 앱
- `api-server/`: 알림 데이터를 처리하는 API 서버
- `decryptor/`: 복호화 모듈 (Rust, Go)

## 4. 현재 상태

저장소에는 Android 앱, API 서버, 복호화 모듈 코드가 있으며, 현재 일시중단 상태입니다.
