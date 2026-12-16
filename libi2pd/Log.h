/*
* Copyright (c) 2013-2026, The PurpleI2P Project
*
* This file is part of Purple i2pd project and licensed under BSD3
*
* See full license text in LICENSE file at top of project tree
*/

#ifndef LOG_H__
#define LOG_H__

#include <ctime>
#include <string>
#include <iostream>
#include <fstream>
#include <sstream>
#include <chrono>
#include <memory>
#include <thread>
#include <functional>
#include <filesystem>
#include <deque>
#include <vector>
#include <mutex>
#include <boost/intrusive/list.hpp>
#include "Queue.h"
#include "util.h"

#ifndef _WIN32
#include <syslog.h>
#endif

enum LogLevel
{
	eLogNone = 0,
	eLogCritical,
	eLogError,
	eLogWarning,
	eLogInfo,
	eLogDebug,
	eNumLogLevels
};

enum LogType {
	eLogStdout = 0,
	eLogStream,
	eLogFile,
#ifndef _WIN32
	eLogSyslog,
#endif
};

namespace i2p
{
namespace log
{
	constexpr size_t NUM_MSGS_BEFORE_POOL_CLEANUP = 1000;

	struct RecentLogEntry
	{
		std::time_t timestamp;
		LogLevel level;
		unsigned short tid;
		std::string text;
	};

	/**
	 * @struct LogMsg
	 * @brief Log message container
	 *
	 * We creating it somewhere with LogPrint(),
	 * then put in MsgQueue for later processing.
	 */
	struct LogMsg: boost::intrusive::list_base_hook<boost::intrusive::link_mode<boost::intrusive::normal_link> >
	{
		std::time_t timestamp;
		std::string text;    /**< message text as single string */
		LogLevel level;      /**< message level */
		std::thread::id tid; /**< id of thread that generated message */

		LogMsg (LogLevel lvl, std::time_t ts, std::string&& txt): timestamp(ts), text(std::move(txt)), level(lvl) {}
	};

	class Log
	{
		private:

			LogType m_Destination;
			LogLevel m_MinLevel;
			std::shared_ptr<std::ostream> m_LogStream;
			std::filesystem::path m_Logfile;
			std::time_t m_LastTimestamp;
			char m_LastDateTime[64];
			i2p::util::MemoryPoolMt<LogMsg> m_MsgsPool;
			i2p::util::IntrusiveQueue<LogMsg> m_Queue;
			boost::intrusive::list<LogMsg> m_ProcessedMsgs;
			bool m_HasColors;
			std::string m_TimeFormat;
			volatile bool m_IsRunning, m_IsStopped;
			std::thread * m_Thread;
			mutable std::mutex m_RecentMutex;
			std::deque<RecentLogEntry> m_RecentLogs;
			static constexpr size_t MAX_RECENT_LOGS = 250;

		private:

			/** prevent making copies */
			Log (const Log &);
			const Log& operator=(const Log&);

			void Run ();
			void Process (LogMsg * msg);

			/**
			 * @brief Makes formatted string from unix timestamp
			 * @param ts Second since epoch
			 *
			 * This function internally caches the result for last provided value
			 */
			const char * TimeAsString(std::time_t ts);

		public:

			Log ();
			~Log ();

			LogType GetLogType () const { return m_Destination; };
			LogLevel GetLogLevel () const { return m_MinLevel; };

			void Start ();
			void Stop ();

			/**
			 * @brief Sets minimal allowed level for log messages
			 * @param level String with wanted minimal msg level
			 */
			void SetLogLevel (const std::string& level);

			/**
			 * @brief Sets log destination to logfile
			 * @param path Path to logfile
			 */
			void SendTo (const std::filesystem::path& path);

			/**
			 * @brief Sets log destination to given output stream
			 * @param os Output stream
			 */
			void SendTo (std::shared_ptr<std::ostream> os);

			/**
			 * @brief Sets format for timestamps in log
			 * @param format String with timestamp format
			 */
			void SetTimeFormat (std::string format) { m_TimeFormat = format; };

	#ifndef _WIN32
			/**
			 * @brief Sets log destination to syslog
			 * @param name Wanted program name
			 * @param facility Wanted log category
			 */
			void SendTo (const char *name, int facility);
	#endif

			/**
			 * @brief Format log message and write to output stream/syslog
			 * @param msg Pointer to processed message
			 */
			void Append(LogMsg *);

			/** @brief Reopen log file */
			void Reopen();

			/** @brief Return recent log entries (newest last) up to maxLevel */
			std::vector<RecentLogEntry> GetRecentLogs (LogLevel maxLevel = eLogDebug, size_t maxCount = 200) const;

			/** @brief Clear the in-memory recent log buffer */
			void ClearRecentLogs ();
			template<typename... TArgs>
			LogMsg * NewLogMsg (TArgs&&... args)
			{
				return m_MsgsPool.AcquireMt (std::forward<TArgs>(args)...);
			}
	};

	Log & Logger();

	typedef std::function<void (const std::string&)> ThrowFunction;
	ThrowFunction GetThrowFunction ();
	void SetThrowFunction (ThrowFunction f);
} // log
} // i2p

inline bool CheckLogLevel (LogLevel level) noexcept
{
	return level <= i2p::log::Logger().GetLogLevel ();
}

/** internal usage only -- folding args array to single string */
template<typename TValue>
void LogPrint (std::stringstream& s, TValue&& arg) noexcept
{
	s << std::forward<TValue>(arg);
}

/**
 * @brief Create log message and send it to queue
 * @param level Message level (eLogError, eLogInfo, ...)
 * @param args Array of message parts
 */
template<typename... TArgs>
void LogPrint (LogLevel level, TArgs&&... args) noexcept
{
	if (!CheckLogLevel (level)) return;

	// fold message to single string
	std::stringstream ss;
	(LogPrint (ss, std::forward<TArgs>(args)), ...);
	auto msg = i2p::log::Logger().NewLogMsg (level, std::time(nullptr), std::move(ss).str());
	msg->tid = std::this_thread::get_id();
	i2p::log::Logger().Append(msg);
}

/**
 * @brief Throw fatal error message with the list of arguments
 * @param args Array of message parts
 */
template<typename... TArgs>
void ThrowFatal (TArgs&&... args) noexcept
{
	auto f = i2p::log::GetThrowFunction ();
	if (!f) return;
	// fold message to single string
	std::stringstream ss("");
	(LogPrint (ss, std::forward<TArgs>(args)), ...);
	f (ss.str ());
}

#endif // LOG_H__
