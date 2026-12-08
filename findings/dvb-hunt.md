# DVB core bug hunt - mainline snapshot 2026-12-08

Scope: `drivers/media/dvb-core/` (dmxdev.c, dvb_demux.c, dvb_frontend.c, dvbdev.c, dvb_vb2.c,
dvb_ringbuffer.c) plus `include/media/demux.h`, `dvb_demux.h`, `dmxdev.h`, `dvbdev.h`, read in
full. Tree: `D:\bugs-in-linux\linux` (shallow clone, no history). No builds, no fixes applied.

Patch check: `lore.kernel.org` and `patchwork.kernel.org` are behind Anubis bot protection from
this environment; the same linux-media messages were checked on `marc.info` instead. The syzbot
dashboard was reachable and used for the two hinted reports.

Note: every patch listed below is *not merged* in this tree - I re-read each affected site and the
unfixed code is still present.

## Ranked candidates

| # | Candidate | Key code | Crash class | Confidence | Existing patch on list |
|---|-----------|----------|-------------|------------|------------------------|
| 1 | Dangling `feed->ts` after feed-start failure leads to two owners of one section feed | `dmxdev.c:652-662`, `dvb_demux.c:838-863`, `dvb_demux.c:1016-1053` | GPF / NULL deref (hinted syzbot bug) | High | Yes, 2026-12-07 |
| 2 | `dvb_frontend_release()` touches `fe->dvb` after adapter teardown | `dvb_frontend.c:2942`, `dvb_frontend.c:3095-3110`, `dvbdev.c:941-948` | UAF / non-static key / mutex magic warning (hinted syzbot bug) | High | Yes, 2026-12-04 |
| 3 | Frontend open failure drops the `dvb_device` reference twice | `dvb_frontend.c:2837`, `dvbdev.c:106-114`, `dvbdev.c:169` | UAF read + refcount underflow | High | Yes (v3 and follow-ups) |
| 4 | Section timeout timer is not synchronized when the feed is stopped | `dmxdev.c:489` vs `dmxdev.c:356-366` | UAF of dmxdev filter / filter array | High | Yes, v2 2026-08-28 |
| 5 | DVR reader state keyed on the shared `may_do_mmap` flag instead of the file | `dmxdev.c:133`, `145-179`, `216-233`, `1309-1330` | Cross-fd vfree/vb2 release, UAF, oops on uninitialized queue | High (tested repro in patch) | Yes, series 2026-12-06 |

---

## 1. Dangling `feed->ts` after `dvb_dmxdev_start_feed()` fails (GPF in `dmx_section_feed_release_filter`)

syzbot: `general protection fault in dmx_section_feed_release_filter`,
https://syzkaller.appspot.com/bug?extid=504c8fb32a90d697fc6a

### Evidence

`dvb_dmxdev_start_feed()` releases the freshly allocated TS feed on both error paths but leaves
`feed->ts` pointing at it:

```c
/* dmxdev.c:644-656 */
ret = dmxdev->demux->allocate_ts_feed(dmxdev->demux, &feed->ts,
				      dvb_dmxdev_ts_callback);
if (ret < 0)
	return ret;
tsfeed = feed->ts;
tsfeed->priv = filter;

ret = tsfeed->set(tsfeed, feed->pid, ts_type, ts_pes, timeout);
if (ret < 0) {
	dmxdev->demux->release_ts_feed(dmxdev->demux, tsfeed);
	return ret;
}
```

`set` can fail on a user-controlled PID: `dvb_dmxdev_add_pid()` accepts any `u16`
(`dmxdev.c:883-903`), while `dmx_ts_feed_set()` rejects values above `DMX_MAX_PID` (0x2000):

```c
/* dvb_demux.c:687-694 */
static int dmx_ts_feed_set(struct dmx_ts_feed *ts_feed, u16 pid, int ts_type, ...)
{
	struct dvb_demux_feed *feed = (struct dvb_demux_feed *)ts_feed;
	struct dvb_demux *demux = feed->demux;

	if (pid > DMX_MAX_PID)
		return -EINVAL;
```

`dvb_dmxdev_filter_start()` then calls `dvb_dmxdev_filter_stop()`, which does nothing because the
filter state is still `DMXDEV_STATE_SET` (the `GO` transition happens only at the end):

```c
/* dmxdev.c:674-678, 768-774 */
if (filter->state < DMXDEV_STATE_SET)
	return -EINVAL;
if (filter->state >= DMXDEV_STATE_GO)
	dvb_dmxdev_filter_stop(filter);
...
case DMXDEV_TYPE_PES:
	list_for_each_entry(feed, &filter->feed.ts, next) {
		ret = dvb_dmxdev_start_feed(dmxdev, filter, feed);
		if (ret < 0) {
			dvb_dmxdev_filter_stop(filter);   /* no-op: state == SET */
			return ret;
		}
	}
```

```c
/* dmxdev.c:551-557 */
static int dvb_dmxdev_filter_stop(struct dmxdev_filter *dmxdevfilter)
{
	...
	if (dmxdevfilter->state < DMXDEV_STATE_GO)
		return 0;
```

The dangling pointer is then reachable from `DMX_REMOVE_PID`:

```c
/* dmxdev.c:917-933 */
if ((filter->type != DMXDEV_TYPE_PES) || (filter->state < DMXDEV_STATE_SET))
	return -EINVAL;
list_for_each_entry_safe(feed, tmp, &filter->feed.ts, next) {
	if ((feed->pid == pid) && (feed->ts != NULL)) {
		feed->ts->stop_filtering(feed->ts);
		filter->dev->demux->release_ts_feed(filter->dev->demux, feed->ts);
```

`dvbdmx_release_ts_feed()` trusts the cast and only checks `state`, never `type`:

```c
/* dvb_demux.c:838-862 */
struct dvb_demux_feed *feed = (struct dvb_demux_feed *)ts_feed;
...
if (feed->state == DMX_STATE_FREE) { ... return -EINVAL; }
feed->state = DMX_STATE_FREE;
feed->filter->state = DMX_STATE_FREE;
dvb_demux_feed_del(feed);
...
```

So the same `dvb_demux_feed`/`dvb_demux_filter` slots can be reallocated by another demux fd as a
section feed while the first fd still holds `feed->ts`. Closing the two handles then calls
`dmx_section_feed_release_filter()` twice on the same section filter; the first call unlinks it,
the second walks a list that no longer contains it:

```c
/* dvb_demux.c:1038-1050 */
spin_lock_irq(&dvbdmx->lock);
f = dvbdmxfeed->filter;
if (f == dvbdmxfilter) {
	dvbdmxfeed->filter = dvbdmxfilter->next;
} else {
	while (f->next != dvbdmxfilter)      /* f can become NULL here */
		f = f->next;
	f->next = f->next->next;
}
dvbdmxfilter->state = DMX_STATE_FREE;
spin_unlock_irq(&dvbdmx->lock);
```

`dvbdmxfilter->feed` is never cleared, so the `dvbdmxfilter->feed != dvbdmxfeed` rejection at
`dvb_demux.c:1025` does not fire on the second release.

Layout cross-check: `struct dmx_ts_feed` has `stop_filtering` at offset 40 (`demux.h:94-105`), which
is exactly where `struct dmx_section_feed` puts `secbuf_base` (`demux.h:163-187`), so the stored TS
callback is what the "stop_filtering" call of the reallocated section feed executes if no section
data has overwritten the buffer. Likewise, `offsetof(struct dvb_demux_filter, next)` is 0x70 with
the 72-byte `dmx_section_filter` + two 18-byte masks, matching the report's null-ptr range
[0x70-0x77].

### Trigger
1. fd A: `DMX_SET_PES_FILTER` with `pid > 0x2000` and `DMX_IMMEDIATE_START` (start fails, `feed->ts` dangles, state stays SET).
2. fd B: `DMX_SET_FILTER` (section) so the freed feed/filter slots are reallocated as `DMX_TYPE_SEC`.
3. fd A: `DMX_REMOVE_PID` with the same PID - releases B's active section feed via the TS path.
4. fd C: another `DMX_SET_FILTER`, reallocating the same slots again.
5. Close B and C - second release walks NULL.

### Consequence
Kernel GPF (NULL dereference at `f->next`), denial of service; the list manipulation happens on a
shared `dvb_demux_filter`, so adjacent slot corruption is possible.

### Confidence
High. The code defects are directly visible above; the syzbot report and the posted patch
(independent author, reproduced on arm64/vidtv) show the dynamic chain.

### Disproof test
Apply the one-line `feed->ts = NULL` change (patch below) and rerun the syz reproducer or the
three-handle vidtv program; if the GPF disappears the chain is confirmed. A `WARN_ON_ONCE(feed->type
!= DMX_TYPE_TS)` in `dvbdmx_release_ts_feed()` would also catch step 3 directly.

### Fix sketch (not applied)
- Primary: set `feed->ts = NULL` after `release_ts_feed()` in both error paths of `dvb_dmxdev_start_feed()`.
- Hardening: reject `type != DMX_TYPE_TS` in `dvbdmx_release_ts_feed()`; clear `dvbdmxfilter->feed` and check `state` in `dmx_section_feed_release_filter()`; check `f` for NULL in the list walk.

### Existing patch
`[PATCH] media: dvb-core: clear feed->ts after releasing it on start failure`, neoLsH,
2026-12-07, Message-ID `tencent_B557F0BA3EADA7B02CAED80F1410C161090A@qq.com`
(https://marc.info/?l=linux-media&m=179663379116078&w=2). `Fixes: 1cb662a31449 ("V4L/DVB (12275):
Add two new ioctls: DMX_ADD_PID and DMX_REMOVE_PID")`, `Closes:` the syzbot report. Two added lines.

---

## 2. `dvb_frontend_release()` dereferences `fe->dvb` after the adapter was freed

syzbot:
- `INFO: trying to register non-static key in dvb_frontend_release`,
  https://syzkaller.appspot.com/bug?extid=4520e4f1dd0df92aeaa6
- `WARNING in dvb_frontend_release`,
  https://syzkaller.appspot.com/bug?extid=2528bcebd696f88fdb4c

### Evidence

```c
/* dvb_frontend.c:2932-2957 */
if ((file->f_flags & O_ACCMODE) != O_RDONLY) {
	fepriv->release_jiffies = jiffies;
	mb();
}

ret = dvb_generic_release(inode, file);

if (dvbdev->users == -1) {
	wake_up(&fepriv->wait_queue);
#ifdef CONFIG_MEDIA_CONTROLLER_DVB
	mutex_lock(&fe->dvb->mdev_lock);
	if (fe->dvb->mdev) {
		mutex_lock(&fe->dvb->mdev->graph_mutex);
		if (fe->dvb->mdev->disable_source)
			fe->dvb->mdev->disable_source(dvbdev->entity);
		mutex_unlock(&fe->dvb->mdev->graph_mutex);
	}
	mutex_unlock(&fe->dvb->mdev_lock);
#endif
```

`fe->dvb` is a raw pointer set at registration (`dvb_frontend.c:3067`) with no reference count.
`struct dvb_adapter` has no kref (`dvbdev.h:105-127`). Teardown does not wait for open frontend
files:

```c
/* dvb_frontend.c:3095-3110 */
int dvb_unregister_frontend(struct dvb_frontend *fe)
{
	...
	mutex_lock(&frontend_mutex);
	dvb_frontend_stop(fe);
	dvb_remove_device(fepriv->dvbdev);
	mutex_unlock(&frontend_mutex);
	dvb_frontend_put(fe);
	return 0;
}
```

```c
/* dvbdev.c:941-948 */
int dvb_unregister_adapter(struct dvb_adapter *adap)
{
	mutex_lock(&dvbdev_register_lock);
	list_del(&adap->list_head);
	mutex_unlock(&dvbdev_register_lock);
	return 0;
}
```

Drivers free the memory containing the adapter right after this (e.g. vidtv:
`vidtv_bridge.c:634` `dvb_unregister_adapter(&dvb->adapter)` then `vidtv_bridge.c:643` `kfree(dvb)`).
The core's own demux path shows the alternative design: `dvb_dmxdev_release()` waits for all open
files first:

```c
/* dmxdev.c:1464-1471 */
if (dmxdev->dvbdev->users > 1) {
	wait_event(dmxdev->dvbdev->wait_queue,
			dmxdev->dvbdev->users == 1);
}
```

### Trigger
Open a frontend device node, then remove/unbind the adapter (USB disconnect, driver unbind, or
vidtv removal), then close the fd. The release path runs after the adapter memory is gone (and,
per the reports, reallocated and zeroed): lockdep finds a NULL key for `mdev_lock`
(`INFO: trying to register non-static key`) or DEBUG_MUTEXES finds `lock->magic != lock`
(`WARNING in dvb_frontend_release`).

### Consequence
Use-after-free of `struct dvb_adapter`; lockdep/DEBUG_MUTEXES splat and a disabled lock validator
(DoS), with further arbitrary access if `mdev`/`disable_source` are followed from stale memory.

### Confidence
High. Two independent syzbot reports fault at exactly `dvb_frontend.c:2942` with the adapter object
already freed; the code shows no lifetime protection and even a `dev_dbg(fe->dvb->device, ...)` at
function entry.

### Disproof test
KASAN build + vidtv: open `/dev/dvb/adapter0/frontend0`, unbind/remove vidtv, close. With the patch
below (skip media teardown when `fe->exit != DVB_FE_NO_EXIT` under `frontend_mutex`) the splat should
not reproduce.

### Fix sketch (not applied)
- Short term (posted): serialize release with `frontend_mutex`, skip the `fe->dvb` media-source teardown when `fe->exit != DVB_FE_NO_EXIT`, and drop the entry `dev_dbg(fe->dvb->device, ...)`.
- Longer term: give the adapter a lifetime tie to open frontends, or make `dvb_unregister_frontend()` wait for `dvbdev->users == -1` (as dmxdev does) before the driver frees the adapter.

### Existing patch
`[PATCH] media: dvb-core: do not touch a removed adapter at frontend release`, YuanZhe Liu,
2026-12-04, Message-ID `20261204170000.kern178-v5@stu.xidian.edu.cn`
(https://marc.info/?l=linux-media&m=179640271630149&w=2). `Fixes: 68ff5767ddc4`.

---

## 3. Frontend open failure drops the `dvb_device` reference twice

syzbot: `KASAN: slab-use-after-free Read in dvb_frontend_open`,
https://syzkaller.appspot.com/bug?extid=40339ea82afa8184ad5d

### Evidence

`dvb_device_open()` takes a reference and owns it on the error path:

```c
/* dvbdev.c:99-114 */
if (dvbdev && dvbdev->fops) {
	int err = 0;
	...
	file->private_data = dvb_device_get(dvbdev);
	replace_fops(file, new_fops);
	if (file->f_op->open)
		err = file->f_op->open(inode, file);
	up_read(&minor_rwsem);
	mutex_unlock(&dvbdev_mutex);
	if (err)
		dvb_device_put(dvbdev);
	return err;
}
```

But the frontend open error path also releases it:

```c
/* dvb_frontend.c:2786-2790 */
if ((ret = dvb_generic_open(inode, file)) < 0)
	goto err1;
if ((file->f_flags & O_ACCMODE) != O_RDONLY) {
...
	ret = dvb_frontend_start(fe);
	if (ret)
		goto err3;
...
err3:
...
err2:
#endif
	dvb_generic_release(inode, file);
err1:
	if (dvbdev->users == -1 && fe->ops.ts_bus_ctrl)
		fe->ops.ts_bus_ctrl(fe, 0);
```

```c
/* dvbdev.c:155-172 */
int dvb_generic_release(struct inode *inode, struct file *file)
{
	struct dvb_device *dvbdev = file->private_data;
	...
	if ((file->f_flags & O_ACCMODE) == O_RDONLY)
		dvbdev->readers++;
	else
		dvbdev->writers++;
	dvbdev->users++;
	dvb_device_put(dvbdev);      /* dvbdev.c:169 */
	return 0;
}
```

`dvb_generic_open()` takes no reference of its own, so this put is the one owned by
`dvb_device_open()`, which then puts again.

### Trigger
Open a frontend node while making `dvb_frontend_start()` fail. The syzbot report shows
`dvb_frontend_start: failed to start kthread (-4)` (-EINTR, signal pending), with a concurrent
device unregister leaving the open's reference as the last one. Then `dvb_generic_release()` frees
`dvbdev`, the subsequent `dvbdev->users` read in `err1` is a UAF, and the outer
`dvb_device_put()` is a refcount underflow (KASAN report and `refcount_t: underflow; use-after-free`).

### Consequence
Slab-use-after-free read at offset 60 (`users`), refcount underflow, possible double free.

### Confidence
High. KASAN allocation/free stacks show the free inside `dvb_generic_release()` called from
`dvb_frontend_open()`, followed by the second put in `dvb_device_open()`.

### Disproof test
Replace the `dvb_generic_release()` in the frontend error path with the counter restores
(`dvbdev->writers++; dvbdev->users++;`) and rerun the syz reproducer with a signal-interrupted open.

### Fix sketch (not applied)
Do not call `dvb_generic_release()` from the open error path; undo the counters directly and leave
the reference to `dvb_device_open()`. (Alternatively make `dvb_generic_open()` take its own ref
and keep release symmetric - but then the file-level ref needs a matching put somewhere.)

### Existing patch
- `[PATCH] media: dvb-core: avoid dropping device ref on frontend open failure`, Yousef Alhouseen,
  2026-06-28, Message-ID `20260628091844.37577-1-alhouseenyousef@gmail.com`
  (https://marc.info/?l=linux-media&m=178263831290992&w=2), `Fixes: 0fc044b2b5e2`.
- `[PATCH v3] media: dvb-core: fix use-after-free in dvb_frontend_open()` (thread last replied
  2026-11-03) and a follow-up reply on 2026-12-02. Not merged in this tree: `dvb_frontend.c:2837`
  still calls `dvb_generic_release()`.

---

## 4. Section timeout timer not synchronized when the section feed is stopped

### Evidence

The timeout callback dereferences the dmxdev filter and its parent dmxdev:

```c
/* dmxdev.c:356-366 */
static void dvb_dmxdev_filter_timeout(struct timer_list *t)
{
	struct dmxdev_filter *dmxdevfilter = timer_container_of(dmxdevfilter, t, timer);

	dmxdevfilter->buffer.error = -ETIMEDOUT;
	spin_lock_irq(&dmxdevfilter->dev->lock);
	dmxdevfilter->state = DMXDEV_STATE_TIMEDOUT;
	spin_unlock_irq(&dmxdevfilter->dev->lock);
	wake_up(&dmxdevfilter->buffer.queue);
}
```

The stop path only deletes the timer, which does not wait for a callback already running on
another CPU:

```c
/* dmxdev.c:481-499 */
static int dvb_dmxdev_feed_stop(struct dmxdev_filter *dmxdevfilter)
{
	dvb_dmxdev_filter_state_set(dmxdevfilter, DMXDEV_STATE_SET);
	switch (dmxdevfilter->type) {
	case DMXDEV_TYPE_SEC:
		timer_delete(&dmxdevfilter->timer);      /* dmxdev.c:489 */
		dmxdevfilter->feed.sec->stop_filtering(dmxdevfilter->feed.sec);
```

The close path then tears the filter down and marks the slot reusable:

```c
/* dmxdev.c:846-873 */
dvb_dmxdev_filter_stop(dmxdevfilter);
dvb_dmxdev_filter_reset(dmxdevfilter);
if (dmxdevfilter->buffer.data) {
	void *mem = dmxdevfilter->buffer.data;
	...
	vfree(mem);
}
dvb_dmxdev_filter_state_set(dmxdevfilter, DMXDEV_STATE_FREE);
```

and device teardown frees the whole filter array:

```c
/* dmxdev.c:1476 */
vfree(dmxdev->filter);
```

### Trigger
Arm a section filter with a non-zero `timeout` (`dvb_dmxdev_filter_timer()`, `dmxdev.c:368-378`,
`add_timer()` at line 376), let the timer callback start on one CPU, and close/stop the filter on
another. `dvb_dmxdev_release()` only waits for open file users, not for the timer callback.

### Consequence
UAF of `struct dmxdev_filter`/`struct dmxdev` (or of the vfree'd filter array during teardown);
also state/error corruption if the slot is reallocated and re-initialized while the callback runs.

### Confidence
High on the race itself (`timer_delete()` vs a running callback is the documented difference to
`timer_delete_sync()`); the exact UAF interleaving needs a preempted callback plus teardown.

### Disproof test
Use `timer_delete_sync()` at the stop boundary and run the close/teardown stress under KASAN; no
report should appear. Without the change, a KASAN report on `dmxdevfilter->dev->lock` after
`vfree(dmxdev->filter)` confirms the window.

### Fix sketch (not applied)
Use `timer_delete_sync()` in `dvb_dmxdev_feed_stop()` (the callback itself must keep the plain
`timer_delete()`).

### Existing patch
`[PATCH v2] media: dvb-core: synchronize section timer on feed stop`, Kazuki Hanai, 2026-08-28,
Message-ID `20260828053244.2010009-1-hnkz.64@gmail.com`
(https://marc.info/?l=linux-media&m=178789510436258&w=2), `Fixes: 1da177e4c3f4`, Cc stable.
Not merged: `dmxdev.c:489` still has `timer_delete()`.

---

## 5. DVR reader state keyed on the shared `may_do_mmap` flag instead of the file

### Evidence

`dmxdev->may_do_mmap` is one bit shared by every demux and dvr file on the device. Each dvr open
resets it, and a demux open sets it:

```c
/* dmxdev.c:133 (dvb_dvr_open) */
dmxdev->may_do_mmap = 0;
...
/* dmxdev.c:145-179 */
if ((file->f_flags & O_ACCMODE) == O_RDONLY)
	need_ringbuffer = true;
else if ((file->f_flags & O_ACCMODE) == O_RDWR) {
	if (!(dmxdev->capabilities & DMXDEV_CAP_DUPLEX)) {
#ifdef CONFIG_DVB_MMAP
		dmxdev->may_do_mmap = 1;
		need_ringbuffer = true;
...
if (need_ringbuffer) {
	...
	mem = vmalloc(DVR_BUFFER_SIZE);
	...
	dmxdev->dvr_buffer.data = mem;
	...
	if (dmxdev->may_do_mmap)
		dvb_vb2_init(&dmxdev->dvr_vb2_ctx, "dvr",
			     &dmxdev->mutex, file->f_flags & O_NONBLOCK);
	dvbdev->readers--;
}
```

```c
/* dmxdev.c:815-819 (dvb_demux_open) */
#ifdef CONFIG_DVB_MMAP
	dmxdev->may_do_mmap = 1;
#else
	dmxdev->may_do_mmap = 0;
#endif
```

`dvb_dvr_release()` decides what to free from that global bit, not from this file's flags:

```c
/* dmxdev.c:216-233 */
if (((file->f_flags & O_ACCMODE) == O_RDONLY) ||
    dmxdev->may_do_mmap) {
	if (dmxdev->may_do_mmap) {
		if (dvb_vb2_is_streaming(&dmxdev->dvr_vb2_ctx))
			dvb_vb2_stream_off(&dmxdev->dvr_vb2_ctx);
		dvb_vb2_release(&dmxdev->dvr_vb2_ctx);
	}
	dvbdev->readers++;
	if (dmxdev->dvr_buffer.data) {
		void *mem = dmxdev->dvr_buffer.data;
		mb();
		spin_lock_irq(&dmxdev->lock);
		dmxdev->dvr_buffer.data = NULL;
		spin_unlock_irq(&dmxdev->lock);
		vfree(mem);
	}
}
```

A plain `O_RDONLY` dvr file never runs `dvb_vb2_init()`, but `dvb_dvr_do_ioctl()` still accepts the
vb2 ioctls:

```c
/* dmxdev.c:1309-1330 */
#ifdef CONFIG_DVB_MMAP
case DMX_REQBUFS:
	ret = dvb_vb2_reqbufs(&dmxdev->dvr_vb2_ctx, parg);
	break;
...
case DMX_QBUF:
	ret = dvb_vb2_qbuf(&dmxdev->dvr_vb2_ctx, parg);
```

`dvb_vb2_reqbufs()` reaches `vb2_core_reqbufs()` (`dvb_vb2.c:309-333`) with a zeroed queue: `q->lock`
is NULL and `q->mmap_lock` was never initialized (`vb2_core_reqbufs()`, videobuf2-core.c:936/969,
takes `q->mmap_lock` and later calls `q->ops->queue_setup` via `call_qop()`).

### Trigger
- Oops: open dvr `O_RDONLY`, `DMX_REQBUFS` (CONFIG_DVB_MMAP build).
- UAF: open dvr `O_RDWR` (reader owns ring buffer + vb2 queue), open dvr `O_WRONLY`, open demux (sets
  `may_do_mmap = 1`), close the writer - its release frees the reader's ring buffer and releases the
  reader's vb2 queue; the next TS packet or queued buffer reaches freed memory.

### Consequence
Use-after-free of `dvr_buffer.data`/`struct dvb_buffer`, oops on an uninitialized `vb2_queue`,
`readers` counter corruption (writer's close increments a reader slot it never took).

### Confidence
High for the cross-fd free and the uninitialized-queue oops; the patch series includes a
KASAN-verified userspace repro.

### Disproof test
Apply the 2-patch series (do not apply here) and rerun the author's test (writer close, reader
buffer completes; `DMX_REQBUFS` on `O_RDONLY` returns -ENOTTY; second reader gets -EBUSY).

### Fix sketch (not applied)
Derive reader/writer state from the file's own access mode and store a per-open pointer (or flags)
instead of the device-wide `may_do_mmap`; reject vb2 ioctls on files that did not initialize the
queue; make `dvb_vb2` forget its partly filled buffer on stream-off.

### Existing patch
`[PATCH 0/2] media: dvb-core: don't free the DVR reader's buffers on a writer's close`,
Mar Dominguez, 2026-12-06, Message-ID `SnsgmEMRyCBIt1g1CUY61JacjXO4DgN6DMOP@talkjune.com`
(https://marc.info/?l=linux-media&m=179653758560574&w=2), patches
`dvb_vb2: forget the partly filled buffer on stream off` and
`dmxdev: tie the DVR reader state to the reader's own file`. Not merged.

---

## Minor observation (unranked)

`dvb_demux_release()` (`dmxdev.c:1250-1267`) and `dvb_dvr_release()` (`dmxdev.c:203-243`) never drop
the `dvb_device` reference taken by `dvb_device_open()` (`dvbdev.c:106`): unlike the frontend path,
they do not call `dvb_generic_release()`/`dvb_device_put()`. This is a kref leak (the `dvb_device`
is never freed), not a memory-safety bug, but it makes the demux/dvr device lifetime depend on the
driver's teardown instead of the file.

---

## Summary

1. Five high-confidence DVB core lifetime bugs were verified in the current tree; the two hinted syzbot reports map to findings 1 and 2.
2. Finding 1: a failed TS feed start leaves `feed->ts` dangling, enabling two owners of one section feed and a NULL-walk GPF in `dmx_section_feed_release_filter`; a two-line patch exists.
3. Finding 2: `dvb_frontend_release()` touches the raw `fe->dvb` pointer after adapter teardown; it explains both the non-static-key and mutex-magic warnings; a patch exists since 2026-12-04.
4. Findings 3-5 (frontend open double put, unsynchronized section timer, shared DVR `may_do_mmap` state) are still present and each already has an unmerged patch or series on linux-media.
5. No fix was applied; all five patches are unmerged in this snapshot, so the bugs are live for mainline.
