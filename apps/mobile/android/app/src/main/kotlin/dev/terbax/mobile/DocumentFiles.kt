package dev.terbax.mobile

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import androidx.annotation.RequiresApi
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream

/** Name and contents of a picked document. Rust reads the fields by name. */
class PickedFile(@JvmField val name: String, @JvmField val bytes: ByteArray)

/**
 * Copies between `content://` documents, the app's private files and the public Downloads
 * folder. The methods block and throw [IOException] or [SecurityException].
 */
internal class DocumentFiles(private val context: Context) {
    companion object {
        const val DEFAULT_MIME = "application/octet-stream"
        private const val MAX_IN_MEMORY_BYTES = 32 * 1024 * 1024
        private const val DOWNLOADS_SUBFOLDER = "Terbax"
        private const val MAX_FOLDER_DEPTH = 64
    }

    private val resolver get() = context.contentResolver

    /** Reads a small document such as a key or a backup. */
    fun read(uri: Uri): PickedFile {
        val out = ByteArrayOutputStream()
        open(uri).use { input ->
            val buffer = ByteArray(16 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (out.size() + count > MAX_IN_MEMORY_BYTES) {
                    throw IOException("The file is larger than 32 MiB")
                }
                out.write(buffer, 0, count)
            }
        }
        return PickedFile(displayName(uri), out.toByteArray())
    }

    /** Returns the name the document got from the user. */
    fun write(uri: Uri, bytes: ByteArray): String {
        val out = resolver.openOutputStream(uri, "wt") ?: throw IOException("Cannot write the file")
        out.use { it.write(bytes) }
        return displayName(uri)
    }

    fun copyFiles(uris: List<Uri>, dir: File): List<File> {
        createDir(dir)
        return uris.map { uri ->
            val target = freeName(dir, displayName(uri))
            open(uri).use { input -> target.outputStream().use(input::copyTo) }
            target
        }
    }

    fun copyFolder(tree: Uri, dir: File): File {
        val root = DocumentsContract.getTreeDocumentId(tree)
        val name = displayName(DocumentsContract.buildDocumentUriUsingTree(tree, root))
        createDir(dir)
        val target = freeName(dir, name)
        copyChildren(tree, root, target, 0)
        return target
    }

    private fun copyChildren(tree: Uri, parent: String, dir: File, depth: Int) {
        if (depth > MAX_FOLDER_DEPTH) throw IOException("The folder is nested too deeply")
        createDir(dir)
        val children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, parent)
        val columns = arrayOf(
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_MIME_TYPE
        )
        val cursor = resolver.query(children, columns, null, null, null)
            ?: throw IOException("Cannot read the folder")
        cursor.use {
            while (it.moveToNext()) {
                val id = it.getString(0)
                val target = freeName(dir, safeName(it.getString(1)))
                if (it.getString(2) == Document.MIME_TYPE_DIR) {
                    copyChildren(tree, id, target, depth + 1)
                } else {
                    val uri = DocumentsContract.buildDocumentUriUsingTree(tree, id)
                    open(uri).use { input -> target.outputStream().use(input::copyTo) }
                }
            }
        }
    }

    /** Copies a file or folder to `Downloads/Terbax` and returns the place for the user. */
    fun saveToDownloads(source: File): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val base = "${Environment.DIRECTORY_DOWNLOADS}/$DOWNLOADS_SUBFOLDER"
            if (source.isDirectory) {
                insertFolder(source, "$base/${freeDownloadFolder(base, source.name)}")
            } else {
                insertFile(source, base)
            }
            return "Downloads/$DOWNLOADS_SUBFOLDER"
        }
        // The public folder needs a storage permission here, so use the app's own one.
        val dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
            ?: throw IOException("The device storage is not available")
        createDir(dir)
        if (!source.copyRecursively(freeName(dir, source.name))) {
            throw IOException("Cannot copy ${source.name}")
        }
        return dir.path
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun insertFolder(source: File, relativePath: String) {
        val files = source.walkTopDown().filter(File::isFile).toList()
        if (files.isEmpty()) throw IOException("The folder has no files")
        for (file in files) {
            val parent = file.parentFile!!.relativeTo(source).path
            insertFile(file, if (parent.isEmpty()) relativePath else "$relativePath/$parent")
        }
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun insertFile(source: File, relativePath: String) {
        val mime = MimeTypeMap.getSingleton()
            .getMimeTypeFromExtension(source.extension.lowercase()) ?: DEFAULT_MIME
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, source.name)
            put(MediaStore.MediaColumns.MIME_TYPE, mime)
            put(MediaStore.MediaColumns.RELATIVE_PATH, relativePath)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("Cannot create ${source.name} in Downloads")
        try {
            val out = resolver.openOutputStream(uri) ?: throw IOException("Cannot write the file")
            out.use { source.inputStream().use { input -> input.copyTo(it) } }
            values.clear()
            values.put(MediaStore.MediaColumns.IS_PENDING, 0)
            resolver.update(uri, values, null, null)
        } catch (err: Exception) {
            resolver.delete(uri, null, null)
            throw err
        }
    }

    /** MediaStore renames duplicate files itself, but would mix the contents of folders. */
    @RequiresApi(Build.VERSION_CODES.Q)
    private fun freeDownloadFolder(base: String, name: String): String =
        candidates(name, isFile = false).first { candidate ->
            val selection = "${MediaStore.MediaColumns.RELATIVE_PATH} LIKE ?"
            resolver.query(
                MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                arrayOf(MediaStore.MediaColumns._ID),
                selection,
                arrayOf("$base/$candidate/%"),
                null
            )?.use { it.count == 0 } ?: true
        }

    private fun open(uri: Uri): InputStream =
        resolver.openInputStream(uri) ?: throw IOException("Cannot read the file")

    private fun createDir(dir: File) {
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("Cannot create ${dir.name}")
    }

    private fun displayName(uri: Uri): String {
        val columns = arrayOf(OpenableColumns.DISPLAY_NAME)
        val name = resolver.query(uri, columns, null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0) else null
        }
        return safeName(name ?: uri.lastPathSegment)
    }

    /** Other apps choose these names, so they must not leave the target folder. */
    private fun safeName(name: String?): String {
        val safe = name.orEmpty().substringAfterLast('/').filterNot(Char::isISOControl)
        return if (safe.isBlank() || safe == "." || safe == "..") "file" else safe
    }

    private fun freeName(dir: File, name: String): File =
        candidates(name, isFile = true).map { File(dir, it) }.first { !it.exists() }

    /** `name.txt`, `name (1).txt`, `name (2).txt`, … */
    private fun candidates(name: String, isFile: Boolean): Sequence<String> {
        val dot = if (isFile) name.lastIndexOf('.').takeIf { it > 0 } ?: name.length else name.length
        val numbered = generateSequence(1) { it + 1 }
            .map { "${name.substring(0, dot)} ($it)${name.substring(dot)}" }
        return sequenceOf(name) + numbered
    }
}
