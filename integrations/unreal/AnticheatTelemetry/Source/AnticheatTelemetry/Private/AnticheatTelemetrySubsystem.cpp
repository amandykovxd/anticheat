// SPDX-License-Identifier: MIT
// Anticheat Telemetry Unreal example. EXAMPLE, NOT A PRODUCTION SDK.

#include "AnticheatTelemetrySubsystem.h"

#include "Dom/JsonObject.h"
#include "HAL/FileManager.h"
#include "HAL/PlatformFileManager.h"
#include "Interfaces/IPluginManager.h"
#include "Misc/Paths.h"
#include "Serialization/JsonReader.h"
#include "Serialization/JsonSerializer.h"

// Packaged Windows games only. In editor builds the watched process would be
// the editor, so the example does nothing there.
#define AC_SIDECAR_SUPPORTED (PLATFORM_WINDOWS && !WITH_EDITOR)

namespace
{
	// Where anticheat-unreal-plugin.zip puts the collector, relative to the
	// plugin folder. Keep in step with AnticheatTelemetry.Build.cs.
	const TCHAR* const BundledDirectory = TEXT("Source/ThirdParty/AnticheatTelemetry/Win64");

	bool IsLowerHex(const FString& Value, int32 Length)
	{
		if (Value.Len() != Length)
		{
			return false;
		}
		for (const TCHAR C : Value)
		{
			if (!((C >= TEXT('0') && C <= TEXT('9')) || (C >= TEXT('a') && C <= TEXT('f'))))
			{
				return false;
			}
		}
		return true;
	}

#if AC_SIDECAR_SUPPORTED
	// Quote one argument so that the C runtime's parser (wmain's argv) gets it
	// back unchanged: double backslashes before a quote and escape quotes.
	FString QuoteArgument(const FString& Argument)
	{
		if (!Argument.IsEmpty() && !Argument.Contains(TEXT(" ")) && !Argument.Contains(TEXT("\t")) &&
			!Argument.Contains(TEXT("\"")))
		{
			return Argument;
		}
		FString Quoted = TEXT("\"");
		int32 Backslashes = 0;
		for (const TCHAR C : Argument)
		{
			if (C == TEXT('\\'))
			{
				++Backslashes;
				continue;
			}
			const int32 Count = C == TEXT('"') ? Backslashes * 2 + 1 : Backslashes;
			for (int32 Index = 0; Index < Count; ++Index)
			{
				Quoted.AppendChar(TEXT('\\'));
			}
			Backslashes = 0;
			Quoted.AppendChar(C);
		}
		for (int32 Index = 0; Index < Backslashes * 2; ++Index)
		{
			Quoted.AppendChar(TEXT('\\'));
		}
		Quoted.AppendChar(TEXT('"'));
		return Quoted;
	}

	FString JoinArguments(const TArray<FString>& Arguments)
	{
		TArray<FString> Quoted;
		for (const FString& Argument : Arguments)
		{
			Quoted.Add(QuoteArgument(Argument));
		}
		return FString::Join(Quoted, TEXT(" "));
	}

	FString ResolvePath(const FString& Path)
	{
		return FPaths::IsRelative(Path) ? FPaths::ConvertRelativePathToFull(FPaths::ProjectDir(), Path) : Path;
	}

	// An empty override means the file bundled with the plugin.
	FString ResolveOrBundled(const FString& Override, const TCHAR* BundledFile)
	{
		if (!Override.IsEmpty())
		{
			return ResolvePath(Override);
		}
		const FString Directory = UAnticheatTelemetrySubsystem::GetBundledDirectory();
		return Directory.IsEmpty() ? FString() : Directory / BundledFile;
	}

	FProcHandle Launch(const FString& Executable, const TArray<FString>& Arguments)
	{
		const FString WorkingDirectory = FPaths::ConvertRelativePathToFull(FPaths::ProjectDir());
		// Detached and hidden: no console window, and the collector outlives
		// the game long enough to log target_exited.
		return FPlatformProcess::CreateProc(
			*Executable, *JoinArguments(Arguments),
			/*bLaunchDetached*/ true, /*bLaunchHidden*/ true, /*bLaunchReallyHidden*/ true,
			/*OutProcessID*/ nullptr, /*PriorityModifier*/ 0, *WorkingDirectory, /*PipeWriteChild*/ nullptr);
	}
#endif
}

bool FAnticheatLaunchTicket::FromJson(const FString& Json, FAnticheatLaunchTicket& OutTicket)
{
	TSharedPtr<FJsonObject> Object;
	const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Json);
	if (!FJsonSerializer::Deserialize(Reader, Object) || !Object.IsValid())
	{
		return false;
	}
	Object->TryGetStringField(TEXT("collector_id"), OutTicket.CollectorId);
	Object->TryGetStringField(TEXT("challenge_id"), OutTicket.ChallengeId);
	Object->TryGetStringField(TEXT("nonce"), OutTicket.Nonce);
	Object->TryGetStringField(TEXT("session_id"), OutTicket.SessionId);
	return OutTicket.IsWellFormed();
}

bool FAnticheatLaunchTicket::IsWellFormed() const
{
	// The collector exits with code 2 (usage) when these lengths are wrong.
	return !CollectorId.IsEmpty() && IsLowerHex(ChallengeId, 32) && IsLowerHex(Nonce, 64) &&
		IsLowerHex(SessionId, 32);
}

bool UAnticheatTelemetrySubsystem::IsSupported()
{
	return AC_SIDECAR_SUPPORTED;
}

FString UAnticheatTelemetrySubsystem::GetBundledDirectory()
{
	// In a packaged game GetBaseDir() is relative to the game's Binaries
	// folder (for example ../../../MyGame/Plugins/AnticheatTelemetry).
	const TSharedPtr<IPlugin> Plugin = IPluginManager::Get().FindPlugin(TEXT("AnticheatTelemetry"));
	if (!Plugin.IsValid())
	{
		return FString();
	}
	return FPaths::ConvertRelativePathToFull(Plugin->GetBaseDir() / BundledDirectory);
}

FString UAnticheatTelemetrySubsystem::DescribeExitCode(int32 ExitCode)
{
	switch (ExitCode)
	{
	case 0: return TEXT("ok (target exited or collector stopped)");
	case 2: return TEXT("usage error (bad flags or malformed ticket)");
	case 3: return TEXT("cannot open the log file");
	case 4: return TEXT("target process not found");
	case 5: return TEXT("access denied (target, driver, manifest or attestation requirement)");
	case 6: return TEXT("internal error");
	default: return FString::Printf(TEXT("unknown exit code %d"), ExitCode);
	}
}

void UAnticheatTelemetrySubsystem::Initialize(FSubsystemCollectionBase& Collection)
{
	Super::Initialize(Collection);
	if (!IsSupported())
	{
		SetStatus(EAnticheatTelemetryStatus::Unsupported);
	}
}

void UAnticheatTelemetrySubsystem::Deinitialize()
{
	if (TickerHandle.IsValid())
	{
		FTSTicker::GetCoreTicker().RemoveTicker(TickerHandle);
		TickerHandle.Reset();
	}
	StopShipper();
	if (Collector.IsValid())
	{
		// Do not terminate the collector: it exits by itself after the game
		// does, recording target_exited for the server.
		FPlatformProcess::CloseProc(Collector);
	}
	Super::Deinitialize();
}

bool UAnticheatTelemetrySubsystem::StartSession(
	const FAnticheatLaunchTicket& Ticket, const FAnticheatTelemetryConfig& Config)
{
#if AC_SIDECAR_SUPPORTED
	if (Collector.IsValid())
	{
		UE_LOG(LogTemp, Warning, TEXT("[Anticheat] a session is already running"));
		return false;
	}
	if (!Ticket.IsWellFormed())
	{
		UE_LOG(LogTemp, Error, TEXT("[Anticheat] malformed launch ticket"));
		SetStatus(EAnticheatTelemetryStatus::Failed);
		return false;
	}

	const FString Directory = FPaths::ConvertRelativePathToFull(FPaths::ProjectSavedDir() / TEXT("Anticheat"));
	IFileManager::Get().MakeDirectory(*Directory, true); // the collector does not create folders
	LogPath = Directory / TEXT("events.jsonl");
	SessionId = Ticket.SessionId;
	LogOffset = FMath::Max<int64>(IFileManager::Get().FileSize(*LogPath), 0);
	Pending.Reset();

	TArray<FString> Arguments = {
		TEXT("--pid"), FString::Printf(TEXT("%u"), FPlatformProcess::GetCurrentProcessId()),
		TEXT("--log"), LogPath,
		TEXT("--quiet"), // nobody reads the sidecar's stdout
		TEXT("--interval-ms"), FString::FromInt(Config.IntervalMs),
		TEXT("--attestation-challenge"), Ticket.ChallengeId,
		TEXT("--attestation-nonce"), Ticket.Nonce,
		TEXT("--attestation-session"), Ticket.SessionId,
		TEXT("--require-attestation"),
	};
	if (Config.KernelMode != EAnticheatKernelMode::Off)
	{
		Arguments.Add(TEXT("--kernel"));
	}
	if (Config.KernelMode == EAnticheatKernelMode::Required)
	{
		Arguments.Add(TEXT("--require-kernel"));
	}

	const FString CollectorPath = ResolveOrBundled(Config.CollectorPath, TEXT("anticheat.exe"));
	if (CollectorPath.IsEmpty() || !FPaths::FileExists(CollectorPath))
	{
		UE_LOG(LogTemp, Error,
			TEXT("[Anticheat] collector not found at '%s': install the release plugin zip or set CollectorPath"),
			*CollectorPath);
		SetStatus(EAnticheatTelemetryStatus::Failed);
		return false;
	}
	Collector = Launch(CollectorPath, Arguments);
	if (!Collector.IsValid())
	{
		UE_LOG(LogTemp, Error, TEXT("[Anticheat] cannot start %s"), *CollectorPath);
		SetStatus(EAnticheatTelemetryStatus::Failed);
		return false;
	}
	SetStatus(EAnticheatTelemetryStatus::Running);
	UE_LOG(LogTemp, Display, TEXT("[Anticheat] collector started for session %s, log %s"), *SessionId, *LogPath);

	if (Config.bStartShipper)
	{
		TArray<FString> ShipperArguments = {
			ResolveOrBundled(Config.ShipperScript, TEXT("tools/telemetry_shipper.py")),
			TEXT("--log"), LogPath,
			TEXT("--spool"), Directory / TEXT("transport.sqlite3"),
			TEXT("--endpoint"), Config.ReceiverUrl,
			TEXT("--collector-id"), Ticket.CollectorId,
		};
		if (!Config.ReceiverCaFile.IsEmpty())
		{
			ShipperArguments.Add(TEXT("--ca-file"));
			ShipperArguments.Add(ResolvePath(Config.ReceiverCaFile));
		}
		Shipper = Launch(Config.ShipperExecutable, ShipperArguments);
	}

	TickerHandle = FTSTicker::GetCoreTicker().AddTicker(
		FTickerDelegate::CreateUObject(this, &UAnticheatTelemetrySubsystem::Poll), 0.5f);
	return true;
#else
	SetStatus(EAnticheatTelemetryStatus::Unsupported);
	return false;
#endif
}

void UAnticheatTelemetrySubsystem::StopShipper()
{
	if (Shipper.IsValid())
	{
		// Unsent batches stay in the spool and are retried the next time a
		// shipper runs with the same spool.
		if (FPlatformProcess::IsProcRunning(Shipper))
		{
			FPlatformProcess::TerminateProc(Shipper);
		}
		FPlatformProcess::CloseProc(Shipper);
	}
}

bool UAnticheatTelemetrySubsystem::Poll(float DeltaTime)
{
	ReadNewLogLines();
	if (!Collector.IsValid() || FPlatformProcess::IsProcRunning(Collector))
	{
		return true; // keep ticking
	}
	int32 ExitCode = -1;
	FPlatformProcess::GetProcReturnCode(Collector, &ExitCode);
	FPlatformProcess::CloseProc(Collector);
	// A collector that dies mid-game is not a verdict: the receiver sees the
	// session go quiet and your server policy decides.
	SetStatus(ExitCode == 0 ? EAnticheatTelemetryStatus::Exited : EAnticheatTelemetryStatus::Failed);
	OnCollectorExited.Broadcast(ExitCode, DescribeExitCode(ExitCode));
	TickerHandle.Reset();
	return false; // stop ticking
}

void UAnticheatTelemetrySubsystem::ReadNewLogLines()
{
	if (LogPath.IsEmpty() || !OnCollectorEvent.IsBound())
	{
		return;
	}
	// bAllowWrite: the collector keeps the file open for writing.
	TUniquePtr<IFileHandle> File(FPlatformFileManager::Get().GetPlatformFile().OpenRead(*LogPath, true));
	if (!File)
	{
		return;
	}
	const int64 Size = File->Size();
	if (Size < LogOffset)
	{
		LogOffset = 0; // the collector rotated the log: new segment
		Pending.Reset();
	}
	if (Size == LogOffset || !File->Seek(LogOffset))
	{
		return;
	}
	// The collector rotates at 32 MiB by default, so a 32-bit count is enough.
	const int32 Start = Pending.Num();
	const int32 Count = static_cast<int32>(Size - LogOffset);
	Pending.AddUninitialized(Count);
	if (!File->Read(Pending.GetData() + Start, Count))
	{
		Pending.SetNum(Start);
		return;
	}
	LogOffset = Size;

	int32 LineStart = 0;
	for (int32 Index = 0; Index < Pending.Num(); ++Index)
	{
		if (Pending[Index] != '\n')
		{
			continue;
		}
		const FUTF8ToTCHAR Converted(reinterpret_cast<const ANSICHAR*>(Pending.GetData() + LineStart), Index - LineStart);
		const FString Line(Converted.Length(), Converted.Get());
		LineStart = Index + 1;

		TSharedPtr<FJsonObject> Record;
		const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Line);
		FString EventName;
		FString Severity;
		if (FJsonSerializer::Deserialize(Reader, Record) && Record.IsValid() &&
			Record->TryGetStringField(TEXT("event"), EventName))
		{
			Record->TryGetStringField(TEXT("severity"), Severity);
			OnCollectorEvent.Broadcast(EventName, Severity, Line);
		}
	}
	Pending.RemoveAt(0, LineStart);
}

void UAnticheatTelemetrySubsystem::SetStatus(EAnticheatTelemetryStatus NewStatus)
{
	if (Status != NewStatus)
	{
		Status = NewStatus;
		OnStatusChanged.Broadcast(NewStatus);
	}
}
