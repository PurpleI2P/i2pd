// Several torrents can be verified at once: one after another, and each one goes on afterwards
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <random>
#include <string>
#include <thread>
#include <vector>
#include <openssl/sha.h>
#include "Crypto.h"
#include "Destination.h"
#include "TorrentsTunnel.h"

using namespace i2p::torrents;
using namespace std::chrono_literals;

static std::filesystem::path g_Dir;

#define CHECK(cond) \
	if (!(cond)) \
	{ \
		fprintf (stderr, "line %d: %s\n", __LINE__, #cond); \
		std::error_code ec; std::filesystem::remove_all (g_Dir, ec); \
		std::_Exit (1); \
	}

static const size_t PIECE = 16384;

static std::string Str (const std::string& s) { return std::to_string (s.length ()) + ":" + s; }

struct Fixture
{
	boost::asio::io_context service;
	boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work { service.get_executor () };
	std::shared_ptr<TorrentsTunnel> tunnel;
	std::thread thread;

	Fixture ()
	{
		auto dest = std::make_shared<i2p::client::ClientDestination> (service, i2p::data::PrivateKeys::CreateRandomKeys (), false);
		tunnel = std::make_shared<TorrentsTunnel> ("test", dest, g_Dir.string (), "", false);
		tunnel->m_DiskIOService.Start ();
		thread = std::thread ([this]() { service.run (); });
	}

	~Fixture ()
	{
		service.stop ();
		thread.join ();
		tunnel->m_DiskIOService.Stop ();
	}

	// complete torrent of two pieces. The second one is damaged, so we can see if it was checked
	std::pair<std::shared_ptr<Torrent>, int> Add (const std::string& name)
	{
		std::string content (2*PIECE, name[0]);
		uint8_t hash[SHA_DIGEST_LENGTH];
		SHA1 ((const uint8_t *)content.data (), PIECE, hash);
		std::string pieces ((const char *)hash, SHA_DIGEST_LENGTH);
		content[PIECE] ^= 1;
		std::ofstream (g_Dir / name, std::ios::binary) << content;
		auto added = tunnel->AddTorrent ("d" + Str ("info") + "d" + Str ("length") + "i" + std::to_string (content.size ()) + "e" +
			Str ("name") + Str (name) + Str ("piece length") + "i" + std::to_string (PIECE) + "e" +
			Str ("pieces") + Str (pieces + pieces) + "ee");
		CHECK (added.first && added.second > 0);
		// files are initialized in the disk I/O thread
		std::promise<void> done;
		boost::asio::post (tunnel->GetDiskIOService (), [&done]() { done.set_value (); });
		done.get_future ().get ();
		CHECK (added.first->IsComplete ());
		return added;
	}

	// wait for everything posted so far
	void Sync ()
	{
		std::promise<void> done;
		boost::asio::post (service, [&done]() { done.set_value (); });
		done.get_future ().get ();
	}

	bool Wait (std::function<bool ()> cond)
	{
		for (int i = 0; i < 500; i++)
		{
			std::promise<bool> result;
			boost::asio::post (service, [&]() { result.set_value (cond ()); });
			if (result.get_future ().get ()) return true;
			std::this_thread::sleep_for (10ms);
		}
		return false;
	}
};

static bool IsChecked (std::shared_ptr<Torrent> torrent) { return !torrent->m_Pieces[1].IsComplete (); }
static bool IsRunning (std::shared_ptr<Torrent> torrent) { return torrent->GetStatus () == eTorrentStatusSeeding; }

int main ()
{
	i2p::crypto::InitCrypto (false);
	g_Dir = std::filesystem::temp_directory_path () / ("i2pd-test-torrents-verify-" + std::to_string (std::random_device{}()));
	std::filesystem::create_directories (g_Dir);
	{
		Fixture f;
		std::vector<std::pair<std::shared_ptr<Torrent>, int> > t;
		for (const char * name: { "a", "b", "c", "d", "e", "f", "g" }) t.push_back (f.Add (name));
		for (auto i: { 1, 3 }) f.tunnel->StopTorrent (t[i].second);
		f.Sync ();

		// nothing is verified before pending disk operations are done
		std::promise<void> disk;
		boost::asio::post (f.tunnel->GetDiskIOService (), [&disk]() { disk.get_future ().get (); });
		for (const auto& it: t) CHECK (f.tunnel->VerifyTorrent (it.second));
		f.tunnel->VerifyTorrent (t[2].second); // again
		f.Sync ();
		for (const auto& it: t) CHECK (!IsChecked (it.first));
		CHECK (t[0].first->GetStatus () == eTorrentStatusVerifyingLocalData);
		for (size_t i = 1; i < t.size (); i++)
			CHECK (t[i].first->GetStatus () == eTorrentStatusQueuedToVerifyLocalData);

		f.tunnel->StartTorrent (t[3].second); // was stopped
		f.tunnel->StopTorrent (t[4].second); // was running
		f.tunnel->RemoveTorrent (t[5].second, false);
		f.Sync ();
		CHECK (t[3].first->GetStatus () == eTorrentStatusQueuedToVerifyLocalData); // starts later
		CHECK (t[4].first->GetStatus () == eTorrentStatusStopped);
		disk.set_value ();

		CHECK (f.Wait ([&t]() { return IsRunning (t[6].first); })); // the last one
		for (auto i: { 0, 2, 3, 6 }) CHECK (IsRunning (t[i].first) && IsChecked (t[i].first));
		CHECK (t[1].first->GetStatus () == eTorrentStatusStopped && IsChecked (t[1].first));
		for (auto i: { 4, 5 }) CHECK (t[i].first->GetStatus () == eTorrentStatusStopped && !IsChecked (t[i].first));
	}
	{
		// stop a torrent while it is verified, then verify and start it again
		Fixture f;
		auto [a, idA] = f.Add ("h");
		auto [b, idB] = f.Add ("i");
		std::promise<void> disk;
		boost::asio::post (f.tunnel->GetDiskIOService (), [&disk]() { disk.get_future ().get (); });
		f.tunnel->VerifyTorrent (idA);
		f.tunnel->VerifyTorrent (idB);
		f.tunnel->StopTorrent (idA);
		f.Sync ();
		disk.set_value ();
		CHECK (f.Wait ([&b = b]() { return IsRunning (b); }));
		CHECK (a->GetStatus () == eTorrentStatusStopped && !IsChecked (a));
		f.tunnel->VerifyTorrent (idA);
		f.tunnel->StartTorrent (idA);
		CHECK (f.Wait ([&a = a]() { return IsRunning (a) && IsChecked (a); }));
	}
	{
		// the final check of a finished download waits for the others, instead of being skipped
		Fixture f;
		auto [a, idA] = f.Add ("j");
		auto [b, idB] = f.Add ("k");
		b->m_IsComplete = false;
		std::promise<void> disk;
		boost::asio::post (f.tunnel->GetDiskIOService (), [&disk]() { disk.get_future ().get (); });
		f.tunnel->VerifyTorrent (idA);
		for (int i = 0; i < 3; i++) // status is updated again and again
			boost::asio::post (f.service, [&f, b = b]() { f.tunnel->VerifyAndCompleteTorrent (b); });
		f.Sync ();
		CHECK (b->GetStatus () == eTorrentStatusQueuedToVerifyLocalData);
		disk.set_value ();
		CHECK (f.Wait ([&b = b]() { return IsChecked (b) && b->GetStatus () == eTorrentStatusDownloading; }));
		CHECK (!b->IsComplete ()); // damaged
		CHECK (f.Wait ([&a = a]() { return IsRunning (a); }));
	}
	{
		// stop during verification: returns at once and drops the queue
		Fixture f;
		auto [a, idA] = f.Add ("l");
		auto [b, idB] = f.Add ("m");
		std::promise<void> disk;
		boost::asio::post (f.tunnel->GetDiskIOService (), [&disk]() { disk.get_future ().get (); });
		f.tunnel->VerifyTorrent (idA);
		f.tunnel->VerifyTorrent (idB);
		f.Sync ();
		f.tunnel->StopVerification ();
		disk.set_value ();
		std::this_thread::sleep_for (200ms);
		CHECK (!IsChecked (a) && !IsChecked (b));
		CHECK (a->GetStatus () == eTorrentStatusStopped && b->GetStatus () == eTorrentStatusStopped);
	}
	std::filesystem::remove_all (g_Dir);
	return 0;
}
