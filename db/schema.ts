import { integer, sqliteTable, text, uniqueIndex, index } from "drizzle-orm/sqlite-core";

export const feeds = sqliteTable("feeds", {
  name:text().primaryKey(), lastSuccess:text(), error:text(), cursor:text(), lease:integer().notNull().default(0), due:integer().notNull().default(0)
});
export const events = sqliteTable("events", {
  seq:integer().primaryKey({autoIncrement:true}), source:text().notNull(), id:text().notNull(), version:text().notNull(),
  updated:text().notNull(), title:text().notNull(), summary:text().notNull(), severity:text().notNull(), url:text().notNull(), notify:integer().notNull()
}, t=>[uniqueIndex("event_version").on(t.source,t.id,t.version), index("by_updated").on(t.updated),index("by_id").on(t.id,t.source,t.seq)]);
export const people = sqliteTable("people", {
  id:text().primaryKey(), channel:text().notNull(), address:text(), fingerprint:text(), frequency:text().notNull(),
  consent:text().notNull(), active:integer().notNull().default(0), expires:integer().notNull(), cursor:integer().notNull().default(0),
  lastDay:text(), lease:integer().notNull().default(0), untilSeq:integer(), tries:integer().notNull().default(0)
}, t=>[uniqueIndex("address_once").on(t.channel,t.fingerprint),index("ready_people").on(t.active,t.lease)]);
export const limits = sqliteTable("limits", { key:text().primaryKey(), total:integer().notNull(), expires:integer().notNull() });
export const channelConfig = sqliteTable("channel_config", {channel:text().primaryKey(), encrypted:text().notNull()});
