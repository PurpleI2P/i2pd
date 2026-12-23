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
	std::pair<std::shared_ptr<Torrent>, int> Add (const std::string& name, bool damaged = true)
	{
		std::string content (2*PIECE, name[0]);
		auto pieces = Hash (content.substr (0, PIECE));
		if (damaged) content[PIECE] ^= 1;
		std::ofstream (g_Dir / name, std::ios::binary) << content;
		return AddContent ("d" + Str ("length") + "i" + std::to_string (content.size ()) + "e" +
			Str ("name") + Str (name) + Str ("piece length") + "i" + std::to_string (PIECE) + "e" +
			Str ("pieces") + Str (pieces + pieces) + "e");
	}

	// complete torrent of two files, one piece each
	std::pair<std::shared_ptr<Torrent>, int> AddDir (const std::string& name)
	{
		std::string content (PIECE, name[0]), files;
		std::filesystem::create_directories (g_Dir / name);
		for (const char * file: { "1", "2" })
		{
			std::ofstream (g_Dir / name / file, std::ios::binary) << content;
			files += "d" + Str ("length") + "i" + std::to_string (PIECE) + "e" + Str ("path") + "l" + Str (file) + "ee";
		}
		auto pieces = Hash (content);
		return AddContent ("d" + Str ("files") + "l" + files + "e" + Str ("name") + Str (name) +
			Str ("piece length") + "i" + std::to_string (PIECE) + "e" + Str ("pieces") + Str (pieces + pieces) + "e");
	}

	static std::string Hash (const std::string& piece)
	{
		uint8_t hash[SHA_DIGEST_LENGTH];
		SHA1 ((const uint8_t *)piece.data (), piece.size (), hash);
		return std::string ((const char *)hash, SHA_DIGEST_LENGTH);
	}

	std::pair<std::shared_ptr<Torrent>, int> AddContent (const std::string& info)
	{
		auto added = tunnel->AddTorrent ("d" + Str ("info") + info + "e");
		CHECK (added.first && added.second > 0);
		SyncDisk (); // files are initialized in the disk I/O thread
		CHECK (added.first->IsComplete ());
		return added;
	}

	void SyncDisk ()
	{
		std::promise<void> done;
		boost::asio::post (tunnel->GetDiskIOService (), [&done]() { done.set_value (); });
		done.get_future ().get ();
	}

	// verify, and do something right after damage was found
	void VerifyAnd (int id, std::function<void ()> action)
	{
		std::promise<void> disk1, disk2, blocked;
		boost::asio::post (tunnel->GetDiskIOService (), [&disk1]() { disk1.get_future ().get (); });
		tunnel->VerifyTorrent (id);
		Sync ();
		boost::asio::post (service, [&blocked]() { blocked.get_future ().get (); });
		disk1.set_value ();
		SyncDisk (); // verification is started
		CHECK (tunnel->m_VerifyingTorrent.wait_for (5s) == std::future_status::ready);
		boost::asio::post (tunnel->GetDiskIOService (), [&disk2]() { disk2.get_future ().get (); });
		action ();
		blocked.set_value ();
		Sync ();
		disk2.set_value ();
		SyncDisk ();
		Sync ();
		SyncDisk ();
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
// all of them are damaged, so they are downloaded again
static bool IsRunning (std::shared_ptr<Torrent> torrent) { return torrent->GetStatus () == eTorrentStatusDownloading; }

static bool Exists (const std::string& name) { return std::filesystem::exists (g_Dir / name); }

static std::string Read (const std::string& name)
{
	std::ifstream f (g_Dir / name, std::ios::binary);
	return { std::istreambuf_iterator<char>(f), {} };
}

int main ()
{
	i2p::crypto::InitCrypto (false);
	g_Dir = std::filesystem::temp_directory_path () / ("i2pd-test-torrents-verify-" + std::to_string (std::random_device{}()));
	std::filesystem::create_directories (g_Dir);
	{
		// damaged piece of a complete torrent is downloaded again
		Fixture f;
		auto [r, id] = f.Add ("r");
		f.tunnel->VerifyTorrent (id);
		CHECK (f.Wait ([&r = r]() { return r->GetStatus () == eTorrentStatusDownloading; }));
		f.SyncDisk ();
		CHECK (!r->IsComplete () && r->GetLeft () == PIECE);
		CHECK (Exists ("r.part") && !Exists ("r"));
		CHECK (Read ("r.resume") == "\x80");
		{
			// also after restart
			Fixture f1;
			f1.tunnel->ReadTorrentFile (g_Dir / "r.torrent");
			auto torrent = f1.tunnel->FindTorrentByID (1);
			CHECK (torrent && !torrent->IsComplete () && torrent->GetLeft () == PIECE);
		}
		// receive it
		std::string data (PIECE, 'r');
		boost::asio::post (f.service, [&f, &r = r, &data]()
		{
			CHECK (r->GetPiece (1).BlockReceived ((const uint8_t *)data.data (), data.size (), 0));
			boost::asio::post (f.tunnel->GetDiskIOService (), [r]()
			{
				for (auto& it: r->GetPieceFileFragments (1))
					CHECK (r->GetPiece (1).Dump (std::move (it)));
			});
			f.tunnel->VerifyAndCompleteTorrent (r);
		});
		CHECK (f.Wait ([&r = r]() { return r->GetStatus () == eTorrentStatusSeeding; }));
		f.SyncDisk ();
		CHECK (Read ("r") == data + data && !Exists ("r.part") && !Exists ("r.resume"));
	}
	{
		// stopped one stays stopped, a good one is not changed
		Fixture f;
		auto [s, idS] = f.Add ("s");
		auto [g, idG] = f.Add ("good", false);
		f.tunnel->StopTorrent (idS);
		f.tunnel->VerifyTorrent (idS);
		f.tunnel->VerifyTorrent (idG);
		f.Sync ();
		CHECK (f.Wait ([&g = g]() { return g->GetStatus () == eTorrentStatusSeeding; }));
		f.SyncDisk ();
		CHECK (Exists ("good") && !Exists ("good.part"));
		CHECK (s->GetStatus () == eTorrentStatusStopped && !s->IsComplete () && Exists ("s.part"));
	}
	{
		// missing file of several is downloaded again
		Fixture f;
		auto [m, id] = f.AddDir ("missing");
		std::filesystem::remove (g_Dir / "missing" / "2");
		f.tunnel->VerifyTorrent (id);
		CHECK (f.Wait ([&m = m]() { return m->GetStatus () == eTorrentStatusDownloading; }));
		CHECK (m->GetPiece (0).IsComplete () && !m->GetPiece (1).IsComplete ());
		CHECK (Exists ("missing/1.part"));
	}
	{
		// no data at all, e.g. disk is not mounted: don't download everything again
		Fixture f;
		auto [n, idN] = f.Add ("nodata");
		std::filesystem::remove (g_Dir / "nodata");
		f.tunnel->VerifyTorrent (idN);
		f.Sync ();
		CHECK (f.Wait ([&n = n]() { return !n->IsVerifying (); }));
		CHECK (n->GetStatus () == eTorrentStatusStopped && n->GetError () == eTorrentErrorFilesystemError);
		CHECK (n->GetPiece (0).IsComplete () && !Exists ("nodata.part"));

		// the same if a file can't be opened. root can open everything
		auto [u, idU] = f.AddDir ("unreadable");
		std::filesystem::permissions (g_Dir / "unreadable" / "2", std::filesystem::perms::none);
		if (!std::ifstream (g_Dir / "unreadable" / "2"))
		{
			f.tunnel->VerifyTorrent (idU);
			f.Sync ();
			CHECK (f.Wait ([&u = u]() { return !u->IsVerifying (); }));
			CHECK (u->GetStatus () == eTorrentStatusStopped && u->GetError () == eTorrentErrorFilesystemError);
			CHECK (u->IsComplete () && Exists ("unreadable/2"));
		}
		else
			printf ("unreadable file skipped, running as root\n");
	}
	{
		// stopped or removed right after damage was found
		Fixture f;
		auto [o, idO] = f.Add ("o");
		f.VerifyAnd (idO, [&f, idO = idO]() { f.tunnel->StopTorrent (idO); });
		CHECK (o->GetStatus () == eTorrentStatusStopped);
		CHECK (o->IsComplete () == Exists ("o") && o->IsComplete () != Exists ("o.part"));
		CHECK (o->IsComplete () == o->GetPiece (1).IsComplete ());
		auto [p, idP] = f.Add ("p");
		f.VerifyAnd (idP, [&f, idP = idP]() { f.tunnel->RemoveTorrent (idP, false); });
		CHECK (Exists ("p") && !Exists ("p.part") && !Exists ("p.resume"));
	}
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
