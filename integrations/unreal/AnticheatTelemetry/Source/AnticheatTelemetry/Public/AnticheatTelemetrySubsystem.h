// SPDX-License-Identifier: MIT
// Anticheat Telemetry Unreal example. EXAMPLE, NOT A PRODUCTION SDK.
//
// Starts anticheat.exe as a sidecar that watches this game process (--pid),
// optionally starts the telemetry shipper, and reports the sidecar's state.
// It never talks to the kernel driver and never decides anything: your
// servers decide from the telemetry the shipper delivers to the receiver.

#pragma once

#include "CoreMinimal.h"
#include "Containers/Ticker.h"
#include "HAL/PlatformProcess.h"
#include "Subsystems/GameInstanceSubsystem.h"
#include "AnticheatTelemetrySubsystem.generated.h"

UENUM(BlueprintType)
enum class EAnticheatTelemetryStatus : uint8
{
	Unsupported, // not a packaged Windows game (editor builds, other platforms)
	Idle,        // no session started yet
	Running,     // the collector sidecar is running
	Exited,      // the collector exited with code 0
	Failed       // the collector could not start or exited with an error code
};

UENUM(BlueprintType)
enum class EAnticheatKernelMode : uint8
{
	Off,         // user-mode scanning only, no driver needed
	IfAvailable, // --kernel
	Required     // --kernel --require-kernel
};

/** What your game backend hands to the client: the receiver's reply to
 *  POST /v1/attestations/challenges plus the collector ID it asked for. */
USTRUCT(BlueprintType)
struct ANTICHEATTELEMETRY_API FAnticheatLaunchTicket
{
	GENERATED_BODY()

	UPROPERTY(BlueprintReadWrite, Category = "Anticheat")
	FString CollectorId;

	UPROPERTY(BlueprintReadWrite, Category = "Anticheat")
	FString ChallengeId; // 32 lowercase hex

	UPROPERTY(BlueprintReadWrite, Category = "Anticheat")
	FString Nonce; // 64 lowercase hex, single use

	UPROPERTY(BlueprintReadWrite, Category = "Anticheat")
	FString SessionId; // 32 lowercase hex, reserved server session

	/** Parse {"collector_id","challenge_id","nonce","session_id",...}. */
	static bool FromJson(const FString& Json, FAnticheatLaunchTicket& OutTicket);

	bool IsWellFormed() const;
};

USTRUCT(BlueprintType)
struct ANTICHEATTELEMETRY_API FAnticheatTelemetryConfig
{
	GENERATED_BODY()

	/** Empty (default): the collector bundled with the plugin, at
	 *  <Plugin>/Source/ThirdParty/AnticheatTelemetry/Win64/anticheat.exe,
	 *  found through IPluginManager and staged by AnticheatTelemetry.Build.cs.
	 *  Set it to override; relative paths resolve against FPaths::ProjectDir(). */
	UPROPERTY(BlueprintReadWrite, EditAnywhere, Category = "Anticheat")
	FString CollectorPath;

	UPROPERTY(BlueprintReadWrite, EditAnywhere, Category = "Anticheat")
	EAnticheatKernelMode KernelMode = EAnticheatKernelMode::Off;

	UPROPERTY(BlueprintReadWrite, EditAnywhere, Category = "Anticheat", meta = (ClampMin = "1000", ClampMax = "3600000"))
	int32 IntervalMs = 5000;

	/** Off by default: delivering from your launcher or the watchdog service
	 *  is more robust. The shipper reads AC_RECEIVER_TOKEN from the
	 *  environment the game inherited; never put the token in the build. */
	UPROPERTY(BlueprintReadWrite, EditAnywhere, Category = "Anticheat")
	bool bStartShipper = false;

	UPROPERTY(BlueprintReadWrite, EditAnywhere, Category = "Anticheat")
	FString ShipperExecutable = TEXT("python.exe");

	/** Empty (default): tools/telemetry_shipper.py next to the bundled
	 *  collector. Otherwise relative paths resolve against FPaths::ProjectDir(). */
	UPROPERTY(BlueprintReadWrite, EditAnywhere, Category = "Anticheat")
	FString ShipperScript;

	UPROPERTY(BlueprintReadWrite, EditAnywhere, Category = "Anticheat")
	FString ReceiverUrl = TEXT("https://telemetry.example.com:8443");

	/** Optional PEM CA bundle for the receiver. */
	UPROPERTY(BlueprintReadWrite, EditAnywhere, Category = "Anticheat")
	FString ReceiverCaFile;
};

DECLARE_DYNAMIC_MULTICAST_DELEGATE_OneParam(FAnticheatStatusChanged, EAnticheatTelemetryStatus, Status);
DECLARE_DYNAMIC_MULTICAST_DELEGATE_TwoParams(FAnticheatCollectorExited, int32, ExitCode, const FString&, Description);
DECLARE_DYNAMIC_MULTICAST_DELEGATE_ThreeParams(FAnticheatCollectorEvent, const FString&, EventName, const FString&, Severity, const FString&, RawLine);

UCLASS()
class ANTICHEATTELEMETRY_API UAnticheatTelemetrySubsystem : public UGameInstanceSubsystem
{
	GENERATED_BODY()

public:
	virtual void Initialize(FSubsystemCollectionBase& Collection) override;
	virtual void Deinitialize() override;

	/** Start watching this process. Call once, as soon as you have the
	 *  ticket: the nonce is single-use and expires. */
	UFUNCTION(BlueprintCallable, Category = "Anticheat")
	bool StartSession(const FAnticheatLaunchTicket& Ticket, const FAnticheatTelemetryConfig& Config);

	/** Stop the optional shipper. The collector stops by itself when the game
	 *  exits (it logs target_exited and exits 0). */
	UFUNCTION(BlueprintCallable, Category = "Anticheat")
	void StopShipper();

	UFUNCTION(BlueprintPure, Category = "Anticheat")
	EAnticheatTelemetryStatus GetStatus() const { return Status; }

	UFUNCTION(BlueprintPure, Category = "Anticheat")
	FString GetSessionId() const { return SessionId; }

	UFUNCTION(BlueprintPure, Category = "Anticheat")
	static bool IsSupported();

	/** Absolute folder of the collector bundled with the plugin
	 *  (<Plugin>/Source/ThirdParty/AnticheatTelemetry/Win64), or empty if the
	 *  plugin cannot be found. */
	UFUNCTION(BlueprintPure, Category = "Anticheat")
	static FString GetBundledDirectory();

	/** Collector exit codes, from src/main.c. */
	UFUNCTION(BlueprintPure, Category = "Anticheat")
	static FString DescribeExitCode(int32 ExitCode);

	UPROPERTY(BlueprintAssignable, Category = "Anticheat")
	FAnticheatStatusChanged OnStatusChanged;

	UPROPERTY(BlueprintAssignable, Category = "Anticheat")
	FAnticheatCollectorExited OnCollectorExited;

	/** Each new local log record. For display only: the game is untrusted. */
	UPROPERTY(BlueprintAssignable, Category = "Anticheat")
	FAnticheatCollectorEvent OnCollectorEvent;

private:
	bool Poll(float DeltaTime);
	void ReadNewLogLines();
	void SetStatus(EAnticheatTelemetryStatus NewStatus);

	EAnticheatTelemetryStatus Status = EAnticheatTelemetryStatus::Idle;
	FString SessionId;
	FString LogPath;
	int64 LogOffset = 0;
	TArray<uint8> Pending;
	FProcHandle Collector;
	FProcHandle Shipper;
	FTSTicker::FDelegateHandle TickerHandle;
};
