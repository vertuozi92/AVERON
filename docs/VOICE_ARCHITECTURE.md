# AVERON Voice (WebRTC + mediasoup)

The voice channel signaling and SFU foundation uses mediasoup v3. The AVERON Socket.IO server authenticates the user, verifies community membership and the channel kind, and then coordinates mediasoup WebRTC transports, producers, and consumers.

## Current implementation

- Voice channel join/leave with membership checks.
- One mediasoup Router per active voice channel (in-memory).
- Separate send and receive WebRTC transports per connected socket.
- Audio capture with echo cancellation, noise suppression, and automatic gain control.
- Audio producer creation and remote producer consumption.
- Consumer resume and remote audio playback.
- Microphone mute by disabling the local audio track.
- Worker shutdown during graceful server termination.
- Screen capture publishing through the existing video producer path.
- Optional system/display audio publishing when the browser and selected capture source expose an audio track.
- Remote screen-share consumption and in-channel video previews.
- Stop sharing from the AVERON control or the browser's native share-stop control.

## Client audio controls

- The client can select an input microphone and output device where the browser supports output routing.
- Noise suppression and automatic gain control are configurable capture constraints. Actual support depends on the browser and device.
- The input meter reports the local microphone level; the speaker test plays a short generated tone through the selected output device.
- The voice-activity detector uses an RMS threshold with a short release interval to drive local and remote speaking indicators. In open-microphone mode it is an activity indicator, not a transmission gate.
- Push-to-talk mutes the outgoing microphone except while Space or the on-screen hold-to-talk control is held. The selected input mode and audio-processing preferences are stored locally in the browser.

## Server configuration

Set these variables in `server/.env`:

```dotenv
MEDIASOUP_LISTEN_IP=0.0.0.0
MEDIASOUP_ANNOUNCED_IP=203.0.113.10
MEDIASOUP_RTC_MIN_PORT=40000
MEDIASOUP_RTC_MAX_PORT=49999
```

Replace the example public address with the actual public IP or DNS-resolved address of the media host. If AVERON runs behind NAT, the announced address must be reachable by clients. Open the configured UDP port range on the host firewall and cloud firewall. TCP fallback is also configured for the WebRTC transports, so allow the same range over TCP if that fallback is required.

The API and Socket.IO endpoint should be served over HTTPS/WSS in production. Browsers generally require a secure context for microphone access, except localhost.

## Client events

- `averon:voice:join`
- `averon:voice:leave`
- `averon:voice:transport:create`
- `averon:voice:transport:connect`
- `averon:voice:produce`
- `averon:voice:consume`
- `averon:voice:consumer:resume`
- `averon:voice:new-producer`
- `averon:voice:peer-left`
- `averon:voice:producer-closed`
- `averon:voice:speaking`

## Deployment and scaling notes

This first implementation keeps workers, routers, peers, transports, and producers in process memory. Run a single AVERON media-server instance for now. Multiple instances require a voice-room coordinator and routing layer so that participants in one room are assigned to the same worker/host, plus a distributed presence/room registry. Production deployment also needs TURN servers for restrictive NAT/firewall networks, monitoring, capacity limits, abuse protection, and load testing.

The client publishes microphone audio, optional screen video, and optional system/display audio when `getDisplayMedia` provides an audio track. Availability depends on browser, operating system, and the selected share source. On Windows, browser/tab or full-display capture may offer audio, while some window-sharing choices do not. The native picker controls which source is shared; AVERON cannot force audio capture when the browser does not provide a track. Camera publishing is not implemented. Screen previews are delivered through the same mediasoup video producer/consumer path. This code is a development foundation, not a claim that public production voice hosting is already deployed.
